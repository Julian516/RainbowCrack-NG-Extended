#include "Corpus.h"
#include "CrackEngine.h"
#include "FileIntegrity.h"
#include "Public.h"
#include <algorithm>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <io.h>
#include <share.h>
#else
#include <sys/file.h>
#include <unistd.h>
#endif

namespace mirage {
namespace fs = std::filesystem;
namespace {
volatile std::sig_atomic_t interrupted = 0;
void onSignal(int sig) { interrupted = sig; CCrackEngine::RequestStop(sig); }

std::string checksum(const std::string& data) {
    Digest digest;
    digest.add(data.data(), data.size());
    return digest.hex();
}
std::string identity(const std::string& path, const std::vector<std::string>& tables) {
    std::ostringstream text;
    text << "reference-corpus-v1\n" << fingerprint(path) << '\n';
    if (!tables.empty() && fs::exists("charset.txt")) text << fingerprint("charset.txt") << '\n';
    for (const auto& table : tables)
        text << fs::path(table).filename().string() << '\n' << tableSeal(table);
    return checksum(text.str());
}

struct Position {
    std::uint64_t offset = 0, rows = 0, found = 0, bytes = 0;
};
class Results {
    std::string path, key;
    std::unique_ptr<FILE,decltype(&std::fclose)> file{nullptr,std::fclose};
    Digest digest;
    void append(const std::string& s) {
        if (std::fwrite(s.data(),1,s.size(),file.get()) != s.size())
            throw std::runtime_error("cannot write corpus results");
        digest.add(s.data(),s.size());
        pos.bytes += s.size();
    }
    void checkpoint() {
        if (std::fflush(file.get())) throw std::runtime_error("cannot flush results");
        // Publish data before checksum: the results bytes must reach stable
        // storage first, otherwise a power loss could leave a state file that
        // points past durable data.
#ifndef _WIN32
        fsync(fileno(file.get()));
#endif
        auto data = std::string("rt-corpus-v1\n") + key + "\n" +
            std::to_string(pos.offset) + " " + std::to_string(pos.rows) + " " +
            std::to_string(pos.found) + " " + std::to_string(pos.bytes) + "\n" + digest.hex() + "\n";
        atomicText(path+".state",data+checksum(data)+"\n");
    }
    void restore(std::uint64_t inputLength) {
        auto data = smallText(path+".state");
        if (data.size() < 65 || data.substr(data.size()-65) != checksum(data.substr(0,data.size()-65)) + "\n")
            throw std::runtime_error("invalid corpus checkpoint checksum");
        std::istringstream in(data);
        std::string version, actualKey, expectedHash;
        if (!(in >> version >> actualKey >> pos.offset >> pos.rows >> pos.found >> pos.bytes >> expectedHash) ||
            version != "rt-corpus-v1" || actualKey != key || pos.offset > inputLength || pos.found > pos.rows ||
            pos.rows > pos.offset || pos.bytes > fs::file_size(path))
            throw std::runtime_error("corpus, tables or results differ from the checkpoint");
        hashPrefix(digest,path,pos.bytes);
        if (digest.hex() != expectedHash) throw std::runtime_error("committed results checksum mismatch");
#ifdef _WIN32
        if (_chsize_s(_fileno(file.get()),pos.bytes) || _fseeki64(file.get(),0,SEEK_END))
#else
        if (ftruncate(fileno(file.get()),pos.bytes) || fseeko(file.get(),0,SEEK_END))
#endif
            throw std::runtime_error("cannot discard uncommitted results");
    }
public:
    Position pos;
    Results(const RunMetrics& run, const std::string& corpus, const std::vector<std::string>& tables)
        : path(run.resultsPath) {
        if (path.empty()) {
            if (run.resume) throw std::invalid_argument("corpus --resume needs --results");
            return;
        }
        key = identity(corpus,tables);
        if (!run.resume && fs::exists(path+".state")) throw std::runtime_error("checkpoint exists; use --resume");
#ifdef _WIN32
        file.reset(_fsopen(path.c_str(),run.resume ? "r+b" : "w+bx",_SH_DENYWR));
#else
        file.reset(std::fopen(path.c_str(),run.resume ? "r+b" : "w+bx"));
        if (file && flock(fileno(file.get()),LOCK_EX|LOCK_NB)) throw std::runtime_error("results are in use");
#endif
        if (!file) throw std::runtime_error("cannot open results exclusively; use a new path or --resume");
        if (run.resume) restore(fs::file_size(corpus));
        else {
            append("row,status\n");
            checkpoint();
        }
    }
    void commit(std::uint64_t offset, std::size_t count, const std::vector<unsigned char>& flags, bool evaluated) {
        if (evaluated && flags.size() != count) throw std::logic_error("incomplete reference batch");
        std::string output;
        for (size_t i = 0; i < count; ++i) {
            ++pos.rows;
            if (evaluated && flags[i]) ++pos.found;
            if (file) {
                output += std::to_string(pos.rows);
                output += !evaluated ? ",valid\n" : flags[i] ? ",found\n" : ",missing\n";
            }
        }
        pos.offset = offset;
        if (file) {
            append(output);
            checkpoint();
        }
    }
};
}

int readCorpus(const std::string& path, const std::vector<std::string>& tables, RunMetrics& run,
               const EvaluateBatch& evaluate) {
    run.protect(path);
    run.parameters["batch_size"] = std::to_string(run.batchSize);
    const auto size = fs::file_size(path);
    std::ifstream input(path,std::ios::binary);
    if (!input) throw std::runtime_error("cannot open corpus: " + path);
    Results results(run,path,tables);
    auto& p = results.pos;
    const auto initialRows = p.rows;
    run.counters["rows_resumed"] = initialRows;
    run.counters["found_resumed"] = p.found;
    run.workUnit = "corpus_rows";
    if (!input.seekg(p.offset)) throw std::runtime_error("cannot seek to corpus checkpoint");
    std::uint64_t offset = p.offset;
    std::vector<std::string> batch;
    std::signal(SIGINT,onSignal);
    std::signal(SIGTERM,onSignal);
#ifdef SIGBREAK
    std::signal(SIGBREAK,onSignal);
#endif
    auto commit = [&] {
        auto flags = evaluate ? evaluate(batch) : std::vector<unsigned char>{};
        results.commit(offset,batch.size(),flags,static_cast<bool>(evaluate));
        run.workCount = run.counters["rows_processed"] = p.rows-initialRows;
        run.counters["rows_committed_total"] = p.rows;
        if (evaluate) run.counters["verified_found"] = p.found;
        batch.clear();
    };
    run.counters["rows_processed"] = 0;
    run.counters["rows_committed_total"] = p.rows;
    if (evaluate) run.counters["verified_found"] = p.found;
    std::string line;
    while (!interrupted && offset < size) {
        // Bound each row even when a malformed input contains no newline.
        auto c = input.get();
        if (c == std::char_traits<char>::eof()) throw std::runtime_error("corpus truncated or unreadable");
        ++offset;
        if (c != '\n') {
            line.push_back(static_cast<char>(c));
            if (line.size() > MAX_PLAIN_LEN+1) throw std::runtime_error("oversized corpus row " + std::to_string(p.rows+batch.size()+1));
            if (offset != size) continue;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line.size() > MAX_PLAIN_LEN)
            throw std::runtime_error("invalid length at corpus row " + std::to_string(p.rows+batch.size()+1));
        batch.push_back(std::move(line));
        line.clear();
        if (batch.size() == run.batchSize) {
            // An interrupted batch is never committed: resume replays it.
            try { commit(); }
            catch (const std::exception&) { if (interrupted) return 128+interrupted; throw; }
        }
    }
    if (interrupted) return 128+interrupted;
    if (fs::file_size(path) != size) throw std::runtime_error("corpus size changed during processing");
    if (!batch.empty()) commit();
    if (!p.rows) throw std::runtime_error("empty corpus");
    if (evaluate)
        std::printf("verified recovery: %llu of %llu (%.2f%%)\n",static_cast<unsigned long long>(p.found),
                    static_cast<unsigned long long>(p.rows),100.0*p.found/p.rows);
    else std::printf("validated rows: %llu\n",static_cast<unsigned long long>(p.rows));
    return 0;
}
}
