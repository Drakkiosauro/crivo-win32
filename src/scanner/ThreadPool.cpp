// Worker threads block producers when queue capacity is reached.
#include "scanner/ThreadPool.hpp"

#include <algorithm>
#include <chrono>

namespace crivo::scanner {

ThreadPool::ThreadPool(size_t threadCount, size_t maxQueueSize)
    : maxQueue_(std::max<size_t>(maxQueueSize, 64)) {
    const size_t n = std::max<size_t>(threadCount, 1);
    workers_.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        workers_.emplace_back(&ThreadPool::workerLoop, this);
    }
}

ThreadPool::~ThreadPool() {
    stop();
}

bool ThreadPool::enqueue(std::function<void()> task, const std::atomic<bool>* cancelFlag) {
    std::unique_lock<std::mutex> lock(mutex_);
    while (queue_.size() >= maxQueue_ && !stopping_) {
        if (cancelFlag && cancelFlag->load(std::memory_order_relaxed)) return false;
        cvSpace_.wait_for(lock, std::chrono::milliseconds(25));
    }
    if (stopping_ || (cancelFlag && cancelFlag->load(std::memory_order_relaxed))) return false;
    queue_.push_back(std::move(task));
    lock.unlock();
    cvWork_.notify_one();
    return true;
}

void ThreadPool::waitIdle() {
    std::unique_lock<std::mutex> lock(mutex_);
    cvIdle_.wait(lock, [&] { return queue_.empty() && active_ == 0; });
}

void ThreadPool::clearPending() {
    std::lock_guard<std::mutex> lock(mutex_);
    queue_.clear();
    cvSpace_.notify_all();
    if (active_ == 0) cvIdle_.notify_all();
}

void ThreadPool::stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return;
        stopping_ = true;
        queue_.clear();
    }
    cvWork_.notify_all();
    cvSpace_.notify_all();
    for (auto& w : workers_) {
        if (w.joinable()) w.join();
    }
    workers_.clear();
}

void ThreadPool::workerLoop() {
    for (;;) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cvWork_.wait(lock, [&] { return stopping_ || !queue_.empty(); });
            if (stopping_ && queue_.empty()) return;
            task = std::move(queue_.front());
            queue_.pop_front();
            ++active_;
        }
        cvSpace_.notify_one();

        try {
            if (task) task();
        } catch (...) {
            // Keep worker alive if a malformed file throws an STL allocation/bounds error.
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            --active_;
            if (queue_.empty() && active_ == 0) cvIdle_.notify_all();
        }
    }
}

} // namespace crivo::scanner
