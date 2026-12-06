#pragma once
#include <exception>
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
    } catch (...) {
        for (auto& thread : threads) thread.join();
        throw;
    }
    for (auto& thread : threads) thread.join();
    for (const auto& error : errors) if (error) std::rethrow_exception(error);
}
}
