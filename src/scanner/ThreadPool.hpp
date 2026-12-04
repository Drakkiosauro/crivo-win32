// Bounded FIFO thread pool to cap memory usage while walking full disks.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace crivo::scanner {

class ThreadPool {
public:
    explicit ThreadPool(size_t threadCount, size_t maxQueueSize = 4096);
    ~ThreadPool();

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    bool enqueue(std::function<void()> task, const std::atomic<bool>* cancelFlag = nullptr);
    void waitIdle();
    void clearPending();
    void stop();

private:
    void workerLoop();

    size_t maxQueue_;
    std::mutex mutex_;
    std::condition_variable cvWork_;
    std::condition_variable cvSpace_;
    std::condition_variable cvIdle_;
    std::deque<std::function<void()>> queue_;
    size_t active_ = 0;
    bool stopping_ = false;
    std::vector<std::thread> workers_;
};

} // namespace crivo::scanner
