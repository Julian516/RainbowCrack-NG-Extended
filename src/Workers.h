#pragma once
#include <exception>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace mirage {
// Caller participates. No exception may leave a thread or unwind past a joinable thread.
template<class Work> void runWorkers(int count, Work work) {
    if (count == 1) { work(0); return; }
    std::vector<std::exception_ptr> errors(count);
    std::vector<std::thread> threads;
    threads.reserve(count - 1);
    auto invoke = [&](int id) {
        try { work(id); }
        catch (...) { errors[id] = std::current_exception(); }
    };
    try {
        for (int id = 1; id < count; ++id) threads.emplace_back(invoke,id);
        invoke(0);
    } catch (const std::system_error& e) {
        // pthread_create typically fails with EAGAIN when RLIMIT_AS leaves no room
        // for thread stacks: surface the likely cause instead of a bare message.
        for (auto& thread : threads) thread.join();
        throw std::runtime_error(std::string("cannot create worker threads (thread stacks count against --memory-limit): ") + e.what());
    } catch (...) {
        for (auto& thread : threads) thread.join();
        throw;
    }
    for (auto& thread : threads) thread.join();
    for (const auto& error : errors) if (error) std::rethrow_exception(error);
}
}
