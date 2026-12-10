// Native C++17 unit and black-box tests. All fixtures live in a new temporary directory.
#include "FileIntegrity.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#endif

namespace fs = std::filesystem;
using Args = std::vector<std::string>;
using Clock = std::chrono::steady_clock;
fs::path bin;
void require(bool ok, const std::string& msg) { if (!ok) throw std::runtime_error(msg); }
std::string read(const fs::path& path) {
    std::ifstream in(path,std::ios::binary);
    require(bool(in),"cannot read "+path.string());
    std::ostringstream data; data << in.rdbuf();
    return data.str();
}
void write(const fs::path& path,const std::string& data) {
    std::ofstream out(path,std::ios::binary);
    out.exceptions(std::ios::badbit|std::ios::failbit);
    out.write(data.data(),data.size());
    out.close();
}
using Child = intptr_t;
Child launch(const std::string& tool, Args args) {
    auto exe = bin/tool;
#ifdef _WIN32
    exe += ".exe";
#endif
    args.insert(args.begin(),exe.string());
    std::vector<char*> argv;
    for (auto& s : args) {
#ifdef _WIN32
        if (s.find(' ') != s.npos) s = "\""+s+"\"";
#endif
        argv.push_back(s.data());
    }
    argv.push_back(nullptr);
#ifdef _WIN32
    auto id = _spawnv(_P_NOWAIT,exe.string().c_str(),argv.data());
#else
    auto id = fork();
    if (id == 0) { execv(exe.c_str(),argv.data()); _exit(127); }
#endif
    require(id != -1,"cannot start "+tool);
    return id;
}
int finish(Child child, bool killChild = false) {
    int status{};
#ifdef _WIN32
    if (killChild) TerminateProcess(reinterpret_cast<HANDLE>(child),99);
    require(_cwait(&status,child,0) != -1,"wait failed");
    return status;
#else
    if (killChild) kill(child,SIGKILL);
    require(waitpid(child,&status,0) == child,"wait failed");
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128+WTERMSIG(status);
#endif
}
double number(const std::string& json,const std::string& field) {
    auto key = "\""+field+"\":";
    auto where = json.find(key);
    require(where != json.npos,"missing metric "+field);
    return std::stod(json.substr(where+key.size()));
}
std::string run(const std::string& tool,Args args, bool success=true) {
    fs::remove("run.json");
    args.insert(args.end(),{"--metrics-json","run.json","--quiet"});
    int code = finish(launch(tool,args));
    std::string cmd = tool;
    for (const auto& a:args) cmd += " "+a;
    require((code == 0) == success,"unexpected exit "+std::to_string(code)+" for "+cmd);
    auto json = read("run.json");
    require(number(json,"exit_code")==code && number(json,"peak_rss_bytes")>0 &&
            number(json,"wall_seconds")>=0 && number(json,"cpu_seconds")>=0 &&
            json.find("\"schema\":\"rcng.run.v1\"")!=json.npos &&
            json.find(success ? "\"status\":\"success\"" : "\"status\":\"error\"")!=json.npos,cmd);
    return json;
}
Args with(Args args,Args extra) { args.insert(args.end(),extra.begin(),extra.end()); return args; }

void unit() {
    mirage::Digest d;
    d.add("a",1);
    auto a = d.hex();
    d.add("bc",2);
    require(a != d.hex() && d.hex()=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA-256 streaming");
    write("bits.rt.coverage.bin",std::string(1,'\x05'));
    write("bits.rt.hashed-coverage.bin",std::string(1,'\x04'));
    mirage::verifyBitmaps("bits.rt",3);
    for (auto bad : {"\x02","\x08"}) {
        write("bits.rt.hashed-coverage.bin",std::string(bad));
        bool rejected=false;
        try { mirage::verifyBitmaps("bits.rt",3); } catch (const std::exception&) { rejected=true; }
        require(rejected,"bitmap subset/padding check");
    }
}
void reference() {
    Args gen{"argon2id","numeric","1","1","0","3","10","sample"};
    Args profile{"--argon2-m","64","--argon2-t","3","--argon2-p","2"};
    std::string table="argon2id_numeric#1-1_0_3x10_sample.rt";
    auto json=run("rtgen",with(with(gen,profile),{"--coverage","--threads","2"}));
    require(number(json,"hashes")==20 && number(json,"reductions")==20 && number(json,"chains_written")==10 &&
            number(json,"unique_visited")+number(json,"revisits")==30,"generation accounting");
    std::string raw=read(table), coverage=read(table+".coverage.bin"), hashed=read(table+".hashed-coverage.bin");
    require(read(table+".argon2").find("m_kib=64\nt=3\np=2\n")!=std::string::npos,"stored parameters");
    run("rtgen",with(gen,{"--argon2-m","32","--argon2-t","1","--argon2-p","2"}),false);
    require(read(table)==raw,"profile mismatch altered table");
    fs::resize_file(table,4*16+3);
    json=run("rtgen",with(with(gen,profile),{"--coverage","--resume"}));
    require(read(table)==raw && read(table+".coverage.bin")==coverage && read(table+".hashed-coverage.bin")==hashed &&
            number(json,"chains_resumed")==4 && number(json,"resume_validation_hashes")==8,"generation resume");
    json=run("rtgen",with(with(gen,profile),{"--coverage","--resume"}));
    require(number(json,"hashes")==0 && number(json,"positions_visited")==30 &&
            number(json,"unique_visited")+number(json,"revisits")==30,"completed coverage resume");
    fs::resize_file(table,48);
    auto prefix=read(table); prefix[16]^=1; write(table,prefix);
    run("rtgen",with(with(gen,profile),{"--resume"}),false);
    require(read(table)==prefix,"invalid prefix accepted");
    write(table,raw);
    run("rtsort",{table,"--resume"});
    run("rtsort",{table,"--verify"});
    write("known.txt","0\r\n2\n7\n9\n2");
    Args search{table,"--test-plains","known.txt","--batch-size","3"};
    auto one=run("rcrack",with(search,{"--results","one.csv"}));
    auto many=run("rcrack",with(search,{"--threads","3","--results","many.csv"}));
    require(read("one.csv")==read("many.csv") && number(many,"verified_found")==5 &&
            number(many,"reference_threads_used")==3 && number(many,"reference_hashes")==5,"known references");
    for (auto key:{"lookup_hashes_total","candidate_walk_hashes","false_alarms","false_alarm_hashes","alarm_verification_hashes"})
        require(number(one,key)==number(many,key),key);
    require(number(one,"lookup_hashes_total")==number(one,"candidate_walk_hashes")+number(one,"alarm_verification_hashes") &&
            number(one,"false_alarm_hashes")<=number(one,"alarm_verification_hashes"),"statistics subsets");
    run("rcrack",with(search,{"--argon2-p","1"}),false);
    auto md=read(table+".argon2");
    fs::remove(table+".argon2");
    run("rcrack",search,false);
    write(table+".argon2",md);
    auto sorted=read(table); sorted[0]^=1; write(table,sorted);
    run("rtsort",{table,"--verify"},false);
    for(auto invalid: {Args{"7","1","1"},Args{"64","0","1"},Args{"64","1","0"}})
        run("rtgen",with(gen,{"--argon2-m",invalid[0],"--argon2-t",invalid[1],"--argon2-p",invalid[2]}),false);
    for(auto tool:{"rtgen","rtsort","rcrack"}) {
        run(tool,{"--help"}); run(tool,{"--version"});
        run(tool,{"--memory-limit","1"},false);
        run(tool,{"--threads","0"},false);
        run(tool,{"--verbose"},false); // --quiet is supplied by the harness
    }
    Args legacy{"argon2idm4t2p1","numeric","1","2","0","2","8","legacy"};
    run("rtgen",legacy);
    auto equivalent=legacy; equivalent[0]="argon2id";
    run("rtgen",with(equivalent,{"--argon2-m","4096","--argon2-t","2","--argon2-p","1"}));
    const std::string old="argon2idm4t2p1_numeric#1-2_0_2x8_legacy.rt";
    require(read(old)==read("argon2id_numeric#1-2_0_2x8_legacy.rt"),"fixed and custom equivalence");
    fs::remove(old+".integrity"); fs::remove(old+".argon2");
    run("rtsort",{old});
    run("rcrack",{old,"--test-plains","known.txt"});
    Args sha{"sha256","numeric","1","1","0","3","10","sha"};
    run("rtgen",sha);
    const std::string shaFile="sha256_numeric#1-1_0_3x10_sha.rt";
    run("rtsort",{shaFile});
    auto sr=run("rcrack",{shaFile,"--test-plains","known.txt","--threads","3"});
    require(number(sr,"verified_found")==5 && number(sr,"reference_hashes")==5,"SHA-256 references");
    auto invalid=sha; invalid[4]="0junk";
    run("rtgen",invalid,false);
    std::cout << "OK generation, deterministic recovery, profiles, counters, CLI and limits\n";
}

using Record = std::array<std::uint64_t,2>;
static_assert(sizeof(Record)==16);
void endpointCoverage(const std::string& algorithm, const std::array<unsigned,2>& endpoints) {
    // Length two hashes only the start. The two fixed starts are 8 and 5.
    const std::string table = algorithm + "_numeric#1-1_0_2x2_endpoints.rt";
    run("rtgen",{algorithm,"numeric","1","1","0","2","2","endpoints","--coverage"});
    const auto records = read(table);
    std::array<Record,2> actual{};
    require(records.size()==sizeof(actual),"endpoint fixture size");
    std::memcpy(actual.data(),records.data(),sizeof(actual));
    require(actual[0]==Record{8,endpoints[0]} && actual[1]==Record{5,endpoints[1]},"endpoint fixture changed");
    run("rtsort",{table});
    const auto visited = read(table+".coverage.bin");
    const auto hashed = read(table+".hashed-coverage.bin");
    require(visited.size()==2 && hashed.size()==2,"numeric fixture bitmap size");
    std::string corpus, expected="row,status\n";
    for (unsigned digit=0; digit<10; ++digit) {
        const bool start = digit==5 || digit==8;
        const bool end = digit==endpoints[0] || digit==endpoints[1];
        const unsigned bit = 1U << (digit%8);
        require(bool(visited[digit/8]&bit)==(start || end) && bool(hashed[digit/8]&bit)==start,
                "visited and hashed positions disagree with the table");
        corpus += std::to_string(digit)+"\n";
        expected += std::to_string(digit+1)+(start ? ",found\n" : ",missing\n");
    }
    write("digits.txt",corpus);
    Args search{table,"--test-plains","digits.txt"};
    auto one = run("rcrack",with(search,{"--results",algorithm+"-one.csv"}));
    auto four = run("rcrack",with(search,{"--threads","4","--results",algorithm+"-four.csv"}));
    require(read(algorithm+"-one.csv")==expected && read(algorithm+"-four.csv")==expected,
            "an endpoint-only digit was counted as recovered, or a start was missed");
    require(number(one,"reference_threads_used")==1 && number(four,"reference_threads_used")==4 &&
            number(four,"verified_found")==2,"reference worker or match count");
    require(number(one,"peak_lookup_workers_used")==1 && number(four,"peak_lookup_workers_used")>1 &&
            number(four,"peak_lookup_workers_used")<=4,"parallel lookup did not process these controls");
    for (auto key : {"targets_total","targets_found","false_alarms","false_alarm_hashes","alarm_verification_hashes","lookup_hashes_total"})
        require(number(one,key)==number(four,key),key);
    require(number(four,"false_alarm_hashes")==number(four,"false_alarms") &&
            number(four,"alarm_verification_hashes")==number(four,"false_alarms")+2,"one hash per alarm");
    std::cout << "OK " << algorithm << " endpoint-only controls, 2/10 found, 1 and 4 reference threads\n";
}

void multiTableReferences() {
    const std::string prefix = "sha256_numeric#1-1_0_3x10_multi";
    for (const std::string suffix : {"A","B"}) {
        run("rtgen", {"sha256","numeric","1","1","0","3","10","multi"+suffix});
        run("rtsort", {prefix+suffix+".rt"});
    }
#ifdef _WIN32
    Args tables{prefix+"?.rt"};
#else
    Args tables{prefix+"A.rt",prefix+"B.rt"};
#endif
    std::string controls, expected = "row,status\n";
    for (int digit=0; digit<10; ++digit) {
        controls += std::to_string(digit)+"\n";
        expected += std::to_string(digit+1)+",found\n";
    }
    write("multi.txt",controls+"outside-0\noutside-1\n");
    expected += "11,missing\n12,missing\n";
    const auto args = with(tables, {"--test-plains","multi.txt"});
    for (const int threads : {1,2,4}) {
        const auto csv = "multi-"+std::to_string(threads)+".csv";
        const auto json = run("rcrack",with(args,{"--threads",std::to_string(threads),"--results",csv}));
        require(read(csv)==expected && number(json,"tables_requested")==2 &&
                number(json,"verified_found")==10, "multi-table results");
        require(number(json,"peak_lookup_workers_used")==threads, "occupied lookup workers");
        require(number(json,"candidate_walk_hashes")==6 && number(json,"false_alarms")==22 &&
                number(json,"alarm_verification_hashes")==55 && number(json,"lookup_hashes_total")==61,
                "multi-table work changed with the thread count");
    }
    write("duplicates.txt","7\n7\n7\n7\n");
    const auto duplicates = run("rcrack",with(tables,{"--test-plains","duplicates.txt","--threads","4"}));
    require(number(duplicates,"reference_threads_used")==4 && number(duplicates,"peak_lookup_workers_used")==1 &&
            number(duplicates,"verified_found")==4, "duplicate rows and occupied lookup workers");
    const auto format = run("rcrack",{"--check-corpus","multi.txt","--batch-size","3","--results","format.csv"});
    require(number(format,"rows_processed")==12 && format.find("\"input_mode\":\"check-corpus\"")!=format.npos &&
            format.find("\"peak_lookup_workers_used\"")==format.npos, "format-only metrics");
    run("rcrack",{"--check-corpus","multi.txt","--threads","2"},false);
    std::cout << "OK SHA-256, two tables, 1/2/4 occupied lookup workers, identical rows and operation counts\n";
}

void sorting(bool benchmark) {
    size_t count = benchmark ? 2097152 : 110000;
    std::vector<Record> records(count);
    std::mt19937_64 rng(901);
    for (auto& r : records) r = {rng()%50000,rng()%4000};
    records.back()=records.front();
    auto dump=[&](const std::string& p) {
        std::ofstream o(p,std::ios::binary);
        o.exceptions(std::ios::badbit|std::ios::failbit);
        o.write(reinterpret_cast<const char*>(records.data()),records.size()*sizeof(Record));
        o.close();
    };
    dump("original.bin");
    std::sort(records.begin(),records.end(),[](auto a,auto b){return a[1]!=b[1]?a[1]<b[1]:a[0]<b[0];});
    dump("expected.bin");
    auto expected=mirage::fingerprint("expected.bin");
    const std::vector<int> sequence=benchmark? std::vector<int>{1,2,4,4,1,2,2,4,1} : std::vector<int>{1,3,4};
    int trial=0;
    for (int threads:sequence) {
        std::string name="records"+std::to_string(++trial)+".rt";
        fs::copy_file("original.bin",name);
        auto json=run("rtsort",{name,"--threads",std::to_string(threads),"--memory-limit","256"});
        require(mirage::fingerprint(name)==expected && number(json,"threads_used")==threads &&
                number(json,"records_published")==count && number(json,"memory_limit_bytes")==256*(1<<20),"deterministic sort");
        if (benchmark) std::cout << "sort threads=" << threads << " records=" << count << " wall_s=" << number(json,"wall_seconds")
                                 << " cpu_s=" << number(json,"cpu_seconds") << " peak_bytes=" << number(json,"peak_rss_bytes") << '\n';
        fs::remove(name);
    }
    if (!benchmark) {
        fs::copy_file("original.bin","restart.rt");
        auto state=fs::path("restart.rt.rtsort-state");
        fs::create_directory(state);
        write(state/"source",mirage::tableSeal("restart.rt"));
        auto input=read("original.bin");
        std::vector<Record> first(1024);
        std::memcpy(first.data(),input.data(),first.size()*sizeof(Record));
        std::sort(first.begin(),first.end(),[](auto a,auto b){return a[1]!=b[1]?a[1]<b[1]:a[0]<b[0];});
        write(state/"block.0",std::string(reinterpret_cast<const char*>(first.data()),first.size()*sizeof(Record)));
        write(state/"block.0.sha256","damaged");
        run("rtsort",{"restart.rt","--resume"},false);
        require(mirage::fingerprint("restart.rt")==mirage::fingerprint("original.bin"),"damaged restart changed input");
        write(state/"block.0.sha256",mirage::fingerprint(state/"block.0"));
        auto resumed=run("rtsort",{"restart.rt","--resume","--threads","3"});
        require(number(resumed,"records_resumed")==first.size() && mirage::fingerprint("restart.rt")==expected &&
                !fs::exists(state),"external sort checkpoint");
    }
    write("damaged.rt","partial");
    run("rtsort",{"damaged.rt"},false);
    require(read("damaged.rt")=="partial","sort modified truncated input");
    write("badorder.rt",std::string(reinterpret_cast<const char*>(records.data()+count-1),16)+
                        std::string(reinterpret_cast<const char*>(records.data()),16));
    run("rtsort",{"badorder.rt","--verify"},false);
    if (benchmark) {
        fs::copy_file("original.bin","external.rt");
        auto json=run("rtsort",{"external.rt","--resume","--threads","2","--memory-limit","96"});
        require(number(json,"initial_runs")>1 && mirage::fingerprint("external.rt")==expected,"external merge");
    }
    std::cout << "OK deterministic sort and binary layout\n";
}
void largeCorpus() {
    const unsigned rows=2000000;
    {
        std::ofstream out("large.txt",std::ios::binary);
        for (unsigned i=0;i<rows;++i) out << "control-" << i << '\n';
        out.close(); require(bool(out),"corpus fixture");
    }
    Args args{"--check-corpus","large.txt","--results","large.csv","--batch-size","8192","--memory-limit","128"};
    auto child=launch("rcrack",with(args,{"--quiet"}));
    auto deadline=Clock::now()+std::chrono::seconds(30);
    while (Clock::now()<deadline) {
        std::error_code ec;
        auto n=fs::file_size("large.csv",ec);
        if (!ec && n>100000 && fs::exists("large.csv.state")) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    int status=finish(child,true);
    require(status!=0 && fs::exists("large.csv.state"),"interruption during a real child run");
    { std::ofstream tail("large.csv",std::ios::binary|std::ios::app); tail << "uncommitted"; }
    auto json=run("rcrack",with(args,{"--resume"}));
    require(number(json,"rows_resumed")>0 && number(json,"rows_resumed")+number(json,"rows_processed")==rows &&
            number(json,"rows_committed_total")==rows,"corpus resume accounting");
    {
        std::ifstream in("large.csv"); std::string line; std::getline(in,line);
        require(line=="row,status","CSV header");
        for (unsigned i=1;i<=rows;++i)
            require(bool(std::getline(in,line)) && line==std::to_string(i)+",valid","CSV row "+std::to_string(i));
        require(!std::getline(in,line),"duplicate trailing CSV rows");
    }
    std::cout << "OK " << rows << " synthetic rows, resumed " << number(json,"rows_resumed")
              << ", peak_bytes=" << number(json,"peak_rss_bytes") << '\n';
    auto done=run("rcrack",with(args,{"--resume"}));
    require(number(done,"rows_processed")==0,"completed resume");
    { std::fstream f("large.csv",std::ios::binary|std::ios::in|std::ios::out); f.put('!'); }
    run("rcrack",with(args,{"--resume"}),false);
    write("short.txt","0\n1\n"); Args shortRun{"--check-corpus","short.txt","--results","small.csv","--batch-size","1"};
    run("rcrack",shortRun);
    write("short.txt","0\n2\n");
    run("rcrack",with(shortRun,{"--resume"}),false);
    write("short.txt",std::string(100000,'x'));
    run("rcrack",{"--check-corpus","short.txt"},false);
    run("rcrack",{"--check-corpus","short.txt","--results","short.txt"},false);
}
// The two false acceptances of the third pass: a forged suffix colliding with
// --start-chain, and a charset changed while generation was running. Both must
// be refused on resume, for a complete table and for a partial prefix.
void generationIdentity() {
    auto starts = [](const std::string& p, int n) {
        auto b = read(p);
        std::vector<std::uint64_t> s;
        for (int i = 0; i < n; ++i) {
            std::uint64_t v;
            std::memcpy(&v, b.data() + static_cast<size_t>(i) * 16, 8);
            s.push_back(v);
        }
        return s;
    };

    // Case 1: suffix "pilot.start3" (range 0) and "--start-chain 3" designate
    // the same file. Resuming it as range 3 must be refused, never accepted.
    run("rtgen",{"sha256","numeric","1","1","0","2","3","pilot.start3"});
    const std::string table = "sha256_numeric#1-1_0_2x3_pilot.start3.rt";
    run("rtgen",{"sha256","numeric","1","1","0","2","3","pilot","--start-chain","3","--resume"},false);
    run("rtgen",{"sha256","numeric","1","1","0","2","3","pilotref","--start-chain","3"});
    const std::string ref = "sha256_numeric#1-1_0_2x3_pilotref.start3.rt";
    require(starts(table,3) == std::vector<std::uint64_t>{8,5,2} &&
            starts(ref,3) == std::vector<std::uint64_t>{9,6,3},"range fixtures");
    // Partial prefix of the same table must refuse too.
    fs::resize_file(table,2*16);
    fs::remove(table+".integrity");
    run("rtgen",{"sha256","numeric","1","1","0","2","3","pilot","--start-chain","3","--resume"},false);

    // Case 2: swap the alphabet while generation is running. The run seals a
    // manifest, so a resume must detect that the recorded alphabet (captured
    // before the first write) differs from the one loaded now.
    auto savedCharset = read("charset.txt");
    auto child = launch("rtgen",{"argon2idm4t2p1","numeric","1","4","0","24","48","alpha",
                                 "--metrics-file","metrics.prom","--quiet"});
    auto deadline = Clock::now()+std::chrono::seconds(10);
    while (!fs::exists("metrics.prom") && Clock::now()<deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    require(fs::exists("metrics.prom"),"generation did not start");
    write("charset.txt","numeric = [9876543210]\n");
    require(finish(child)==0,"generation completed");
    const std::string atable = "argon2idm4t2p1_numeric#1-4_0_24x48_alpha.rt";
    run("rtgen",{"argon2idm4t2p1","numeric","1","4","0","24","48","alpha","--resume"},false);
    // Partial prefix of the same table must refuse too.
    fs::resize_file(atable,2*16);
    fs::remove(atable+".integrity");
    run("rtgen",{"argon2idm4t2p1","numeric","1","4","0","24","48","alpha","--resume"},false);
    write("charset.txt",savedCharset);
    std::cout << "OK generation identity: range collision and alphabet change refused, complete and partial\n";
}

void largeReferenceCorpus() {
    constexpr unsigned rows = 2000000;
    constexpr unsigned spacing = rows / 10;
    run("rtgen",{"sha256","numeric","1","1","0","2","10","controls"});
    const std::string table = "sha256_numeric#1-1_0_2x10_controls.rt";
    run("rtsort",{table});
    {
        std::ofstream out("references.txt",std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        for (unsigned i = 0; i < rows; ++i) {
            if (i % spacing == 0) out << i / spacing;
            else out << "control-" << i;
            out << '\n';
        }
        out.close();
    }
    auto json = run("rcrack",{table,"--test-plains","references.txt","--threads","2","--batch-size","256",
                             "--results","references.csv","--memory-limit","128"});
    require(number(json,"reference_hashes") == rows && number(json,"rows_committed_total") == rows &&
            number(json,"targets_total") == rows && number(json,"verified_found") == 10,"large reference totals");
    std::ifstream in("references.csv");
    std::string line;
    require(bool(std::getline(in,line)) && line == "row,status","reference CSV header");
    for (unsigned i = 0; i < rows; ++i) {
        auto expected = std::to_string(i + 1) + (i % spacing == 0 ? ",found" : ",missing");
        require(bool(std::getline(in,line)) && line == expected,"incorrect reference CSV row " + std::to_string(i+1));
    }
    require(!std::getline(in,line),"trailing reference CSV rows");
    std::cout << "OK distinct_reference_rows=" << rows << " found=10 peak_bytes=" << number(json,"peak_rss_bytes")
              << " wall_s=" << number(json,"wall_seconds") << '\n';
}
int main(int argc,char** argv) {
    auto original=fs::current_path();
    fs::path directory;
    try {
        require(argc>=2 && argc<=4,"runtime-tests BIN [--test | --bench-sort | --large-reference] [CHARSET]");
        bin=fs::absolute(argv[1]);
        auto charset=argc==4?fs::absolute(argv[3]):bin/"charset.txt";
        bool benchmark=argc>=3 && std::string(argv[2])=="--bench-sort";
        bool references=argc>=3 && std::string(argv[2])=="--large-reference";
        require(argc<3 || benchmark || references || std::string(argv[2])=="--test","unknown test mode");
        auto stamp=Clock::now().time_since_epoch().count();
        directory=fs::temp_directory_path()/("rcng-tests-"+std::to_string(stamp));
        require(fs::create_directory(directory),"cannot create test directory");
        fs::copy_file(charset,directory/"charset.txt");
        fs::current_path(directory);
        if (references) largeReferenceCorpus();
        else {
            if (!benchmark) {
                unit();
                reference();
                endpointCoverage("sha256",{0,3});
                endpointCoverage("argon2idm4t2p1",{3,3});
                multiTableReferences();
            }
            sorting(benchmark);
            if (!benchmark) { largeCorpus(); generationIdentity(); }
        }
        fs::current_path(original);
        fs::remove_all(directory);
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << "\nfixtures: " << directory << '\n';
        return 1;
    }
}
