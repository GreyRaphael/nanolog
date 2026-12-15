#include "spsc.hpp"

#include <cstdlib>
#include <cstring>
#include <format>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

#define TEST_CHECK(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "Check failed at " << __FILE__ << ":" << __LINE__ << ": " #cond << '\n';  \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

void test_heap() {
    SPSCVarQueueHeap queue(64 * 1024);
    constexpr int test_count = 1'000'000;

    std::thread consumer([&] {
        int expected_val = 0;
        int received_count = 0;

        while (received_count < test_count) {
            bool success = queue.tryPop([&](SPSCVarQueueHeap::MsgHeader* h) {
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                TEST_CHECK(*data_ptr == expected_val);
                expected_val++;
                received_count++;
            });

            if (!success) {
                std::this_thread::yield();
            }
        }
        std::cout << "consumer " << std::this_thread::get_id() << " recv " << received_count << '\n';
    });

    std::thread producer([&] {
        for (int i = 0; i < test_count; ++i) {
            while (!queue.tryPush(sizeof(int), [&](SPSCVarQueueHeap::MsgHeader* h) {
                h->msg_type = 1;
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                *data_ptr = i;
            })) {
                std::this_thread::yield();
            }
        }
        std::cout << "producer " << std::this_thread::get_id() << " send " << test_count << '\n';
    });

    producer.join();
    consumer.join();
    std::cout << "test_heap pass!\n";
}

void test_heap_str() {
    auto queue = std::make_shared<SPSCVarQueueHeap>(64 * 1024);
    constexpr int test_count = 10'000;

    std::thread consumer([&] {
        int expected_val = 0;
        int received_count = 0;

        while (received_count < test_count) {
            bool success = queue->tryPop([&](auto* h) {
                auto data_ptr = reinterpret_cast<char*>(h + 1);
                auto received_str = std::string(data_ptr, h->size - sizeof(SPSCVarQueueHeap::MsgHeader));
                auto expected_str = std::format("hello{}", expected_val);
                TEST_CHECK(received_str == expected_str);
                expected_val++;
                received_count++;
            });

            if (!success) {
                std::this_thread::yield();
            }
        }
        std::cout << "consumer " << std::this_thread::get_id() << " recv " << received_count << '\n';
    });

    std::thread producer([&] {
        for (int i = 0; i < test_count; ++i) {
            auto s = std::format("hello{}", i);
            while (!queue->tryPush(static_cast<uint16_t>(s.size()), [&](auto* h) {
                h->msg_type = 2;
                std::memcpy(h + 1, s.data(), s.size());
            })) {
                std::this_thread::yield();
            }
        }
        std::cout << "producer " << std::this_thread::get_id() << " send " << test_count << '\n';
    });

    producer.join();
    consumer.join();
    std::cout << "test_heap_str pass!\n";
}

using SPSCVarQueueOnStack = SPSCVarQueueStack<64 * 1024>;

void test_stack() {
    SPSCVarQueueOnStack queue;
    TEST_CHECK(queue.front() == nullptr);
    constexpr int test_count = 1'000'000;

    std::thread consumer([&] {
        int expected_val = 0;
        int received_count = 0;

        while (received_count < test_count) {
            bool success = queue.tryPop([&](SPSCVarQueueOnStack::MsgHeader* h) {
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                TEST_CHECK(*data_ptr == expected_val);
                expected_val++;
                received_count++;
            });

            if (!success) {
                std::this_thread::yield();
            }
        }
        std::cout << "consumer " << std::this_thread::get_id() << " recv " << received_count << '\n';
    });
    std::thread producer([&] {
        for (int i = 0; i < test_count; ++i) {
            while (!queue.tryPush(sizeof(int), [&](SPSCVarQueueOnStack::MsgHeader* h) {
                h->msg_type = 1;
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                *data_ptr = i;
            })) {
                std::this_thread::yield();
            }
        }
        std::cout << "producer " << std::this_thread::get_id() << " send " << test_count << '\n';
    });

    producer.join();
    consumer.join();
    std::cout << "test_stack pass!\n";
}

void test_stack2heap_unique() {
    auto queue = std::make_unique<SPSCVarQueueOnStack>();
    TEST_CHECK(queue->front() == nullptr);
    constexpr int test_count = 500'000;

    std::thread consumer([&] {
        int expected_val = 0;
        int received_count = 0;

        while (received_count < test_count) {
            bool success = queue->tryPop([&](SPSCVarQueueOnStack::MsgHeader* h) {
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                TEST_CHECK(*data_ptr == expected_val);
                expected_val++;
                received_count++;
            });

            if (!success) {
                std::this_thread::yield();
            }
        }
    });
    std::thread producer([&] {
        for (int i = 0; i < test_count; ++i) {
            while (!queue->tryPush(sizeof(int), [&](SPSCVarQueueOnStack::MsgHeader* h) {
                h->msg_type = 1;
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                *data_ptr = i;
            })) {
                std::this_thread::yield();
            }
        }
    });

    producer.join();
    consumer.join();
    std::cout << "test_stack2heap_unique pass!\n";
}

void test_stack2heap_shared() {
    auto queue = std::make_shared<SPSCVarQueueOnStack>();
    TEST_CHECK(queue->front() == nullptr);
    constexpr int test_count = 500'000;

    std::thread consumer([&] {
        int expected_val = 0;
        int received_count = 0;

        while (received_count < test_count) {
            bool success = queue->tryPop([&](SPSCVarQueueOnStack::MsgHeader* h) {
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                TEST_CHECK(*data_ptr == expected_val);
                expected_val++;
                received_count++;
            });

            if (!success) {
                std::this_thread::yield();
            }
        }
    });
    std::thread producer([&] {
        for (int i = 0; i < test_count; ++i) {
            while (!queue->tryPush(sizeof(int), [&](SPSCVarQueueOnStack::MsgHeader* h) {
                h->msg_type = 1;
                int* data_ptr = reinterpret_cast<int*>(h + 1);
                *data_ptr = i;
            })) {
                std::this_thread::yield();
            }
        }
    });

    producer.join();
    consumer.join();
    std::cout << "test_stack2heap_shared pass!\n";
}

void test_boundary_overflow() {
    {
        alignas(SPSCVarQueueOnStack) unsigned char dirty_mem[sizeof(SPSCVarQueueOnStack)];
        std::memset(dirty_mem, 0xA5, sizeof(dirty_mem));
        auto* q = new (dirty_mem) SPSCVarQueueOnStack();
        TEST_CHECK(q->front() == nullptr);
        TEST_CHECK(q->alloc(65532) == nullptr);
        TEST_CHECK(q->alloc(65535) == nullptr);
        TEST_CHECK(q->tryPush(sizeof(int), [](SPSCVarQueueOnStack::MsgHeader* h) {
            *reinterpret_cast<int*>(h + 1) = 12345;
        }));
        bool popped = q->tryPop([](SPSCVarQueueOnStack::MsgHeader* h) {
            TEST_CHECK(*reinterpret_cast<int*>(h + 1) == 12345);
        });
        TEST_CHECK(popped);
        TEST_CHECK(q->front() == nullptr);
        q->~SPSCVarQueueOnStack();
    }

    {
        SPSCVarQueueHeap q(128 * 1024);
        TEST_CHECK(q.front() == nullptr);
        TEST_CHECK(q.alloc(65532) == nullptr);
        TEST_CHECK(q.alloc(65535) == nullptr);
        TEST_CHECK(q.alloc(65531) != nullptr);
    }

    std::cout << "test_boundary_overflow pass!\n";
}

int main() {
    test_boundary_overflow();
    test_heap();
    test_heap_str();
    test_stack();
    test_stack2heap_unique();
    test_stack2heap_shared();
}
