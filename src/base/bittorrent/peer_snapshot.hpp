#pragma once

#include <atomic>
#include <cassert>
#include <cstdint>
#include <utility>
#include <vector>

// Immutable-snapshot publication for the anti-leech plugins.
//
// One writer thread (the app thread: subscription refresh, shadowban list
// edits) publishes fully built snapshots; one reader thread (the libtorrent
// network thread) reads them. The reader never locks and never refcounts:
// it announces the pointer it is about to walk in a hazard slot, re-checks
// that the pointer is still current, and only then dereferences it. The
// writer deletes a replaced snapshot immediately unless the hazard slot
// names it, in which case deletion is deferred to a later publish. This
// keeps reclamation bounded (unlike retiring every snapshot until shutdown)
// while a reader can never walk freed memory, no matter how long it stalls
// between loading the pointer and announcing it.
//
// The single-reader-thread assumption is load-bearing: there is exactly one
// hazard slot. All current readers run on the libtorrent network thread.
namespace AntiLeechDetail
{
    template <typename T>
    class published_snapshot
    {
    public:
        explicit published_snapshot(T *initial = nullptr)
            : m_current(initial)
        {
        }

        ~published_snapshot()
        {
            // The reader thread must already be stopped (session teardown).
            delete m_current.load(std::memory_order_relaxed);
            for (T *ptr : m_pending)
                delete ptr;
        }

        published_snapshot(const published_snapshot &) = delete;
        published_snapshot &operator=(const published_snapshot &) = delete;

        // RAII read access. While the guard lives, the snapshot it names
        // cannot be deleted by a concurrent publish().
        class read_guard
        {
        public:
            explicit read_guard(published_snapshot &owner)
                : m_owner(owner)
            {
                // One hazard slot: nested guards on the same snapshot would
                // clear each other's announcement. No current call site
                // nests; keep it that way.
                assert(m_owner.m_guardDepth == 0);
                ++m_owner.m_guardDepth;
                for (;;)
                {
                    m_ptr = m_owner.m_current.load(std::memory_order_seq_cst);
                    m_owner.m_hazard.store(m_ptr, std::memory_order_seq_cst);
                    if (m_owner.m_current.load(std::memory_order_seq_cst) == m_ptr)
                        break;
                }
            }

            ~read_guard()
            {
                --m_owner.m_guardDepth;
                m_owner.m_hazard.store(nullptr, std::memory_order_seq_cst);
            }

            read_guard(const read_guard &) = delete;
            read_guard &operator=(const read_guard &) = delete;

            const T *get() const noexcept { return m_ptr; }
            const T *operator->() const noexcept { return m_ptr; }
            explicit operator bool() const noexcept { return m_ptr != nullptr; }

        private:
            published_snapshot &m_owner;
            const T *m_ptr = nullptr;
        };

        read_guard read() { return read_guard(*this); }

        // Pointer identity only (cache keys, change detection). Dereferencing
        // the result requires a read_guard.
        const T *current() const noexcept
        {
            return m_current.load(std::memory_order_acquire);
        }

        // Bumped on every publish; readers cache verdicts against it.
        std::uint64_t generation() const noexcept
        {
            return m_generation.load(std::memory_order_acquire);
        }

        // Writer thread only.
        void publish(T *fresh)
        {
            T *old = m_current.exchange(fresh, std::memory_order_seq_cst);
            m_generation.fetch_add(1, std::memory_order_acq_rel);
            reclaim(old);
            sweepPending();
        }

        // Mutable access to the initial snapshot, for filling it before any
        // reader can see it (startup cache load). Never call after publish().
        T *initialMutable() noexcept
        {
            return m_current.load(std::memory_order_relaxed);
        }

    private:
        void reclaim(T *ptr)
        {
            if (!ptr)
                return;
            if (m_hazard.load(std::memory_order_seq_cst) != ptr)
                delete ptr;
            else
                m_pending.push_back(ptr);
        }

        void sweepPending()
        {
            const T *hazard = m_hazard.load(std::memory_order_seq_cst);
            std::vector<T *> keep;
            for (T *ptr : m_pending)
            {
                if (ptr != hazard)
                    delete ptr;
                else
                    keep.push_back(ptr);
            }
            m_pending = std::move(keep);
        }

        std::atomic<T *> m_current;
        std::atomic<const T *> m_hazard = nullptr;
        std::atomic<std::uint64_t> m_generation = 0;
        std::vector<T *> m_pending;   // writer thread only
        int m_guardDepth = 0;         // reader thread only
    };
}
