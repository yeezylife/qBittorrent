#pragma once

// Behavioral anti-leech engine, logic aligned to PBH-BTN/PeerBanHelper's
// ProgressCheatBlocker, MultiDialingBlocker and AutoRangeBan modules.
//
// Implements three closely related detection modules that operate on sampling
// each connection's actual transfer counters rather than on client signatures:
//
//   1. 进度检查器 / Progress-Cheat Blocker (PCB)
//       - under-reported progress / difference : we accumulate how many bytes we
//         uploaded to an IP-group across reconnects (PBH "tracking uploaded
//         increase total"). That cumulative count sets a *minimum* the peer must
//         genuinely have downloaded. If it reports noticeably less, it is lying
//         -> ban (PBH differenceTest).
//       - progress rewind : the highest non-zero progress an IP-group ever
//         reported vs. what it reports now. Dropping more than allowed means it
//         reset/faked its progress -> ban (PBH progressRewind). The comparison
//         is against the historical maximum, so rewinding in small steps
//         does not evade it.
//       - excess download : cumulative uploads exceeding the torrent size
//         (floored at the minimum torrent size) x threshold -> ban (PBH
//         excessiveClient).
//       - every progress-based suspicion must persist for a short confirmation
//         window (PBH "max-wait-duration" / ban-delay window) before it is acted
//         on, and a 0% report is never trusted or stored. This is what makes a
//         reconnecting seeder (brief 0% until its bitfield arrives) safe from
//         false bans while cheating low-reporting peers are still caught.
//   2. 多拨封禁 / Multi-dial blocker
//       - counts *distinct* IPs inside one subnet that are connected to the
//         same torrent. Beyond a tolerance it is treated as one user hogging
//         many connections to refuse to trade -> ban the whole subnet.
//   3. 自动范围封禁 / Auto range-ban
//       - whenever an IP is banned the neighbouring /30 (v4) /48 (v6) range
//         is banned too, and every peer in it self-disconnects.
//
// Enforcement is not tick-only: a banned address is refused at handshake
// time and its requests are swallowed, so reconnecting does not buy a
// one-second download window. The final upload counter is also sampled on
// disconnect, so short connections still feed the cumulative tracking.
//
// NOTE ON THREADING / DEADLOCKS
// All callbacks of a libtorrent plugin run on the libtorrent network thread.
// Calling most *public* session/torrent APIs from there (session::get_torrents,
// session::set_ip_filter, ...) deadlocks. Therefore this implementation
// performs NO session-wide enumeration: every peer plugin maintains the shared
// state, and enforcement is done by each peer disconnecting *itself* when its
// own address ends up on a ban list. The only libtorrent APIs touched from
// inside a plugin are peer_connection_handle (get_peer_info / disconnect) and a
// lazy, cache-only torrent_handle::torrent_file() used once to resolve a
// magnet's size / private flag - both are safe to call on the network thread.
//
// The ban decision thresholds below are intentionally *aggressive*
// ("宁错杀不放过"): tune them down if you get too many false positives.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <boost/asio/error.hpp>

#include <libtorrent/address.hpp>
#include <libtorrent/extensions.hpp>
#include <libtorrent/peer_connection_handle.hpp>
#include <libtorrent/peer_info.hpp>
#include <libtorrent/socket.hpp>
#include <libtorrent/torrent_handle.hpp>

#include <QByteArray>
#include <QFile>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTextStream>

#include "base/global.h"
#include "base/logger.h"
#include "base/net/downloadmanager.h"
#include "base/path.h"
#include "base/preferences.h"
#include "base/profile.h"
#include "peer_snapshot.hpp"
#include "peer_torrent_context.hpp"

namespace
{

// ---------------------------------------------------------------------------
// Aggressive detection thresholds (extreme / strict mode)
// ---------------------------------------------------------------------------

// PBH "maximum-difference": if the fraction of the torrent we actually uploaded
// to a peer exceeds the progress it reports by more than this, it is under-
// reporting. (PBH compares expected=computedUploaded/size vs reported.)
constexpr float kMaxProgressDiff = 0.02f;

// PBH "rewind-maximum-difference": how much progress a peer may drop between
// reports before we consider it to have faked progress (reconnect reset).
constexpr float kRewindMaxDiff = 0.02f;

// PBH "max-wait-duration" (ms): the difference-test confirmation window.
// A suspicion is only acted on once it persists for at least this long, so
// a brief transient (reported progress catching up to our upload count)
// never triggers a false ban.
constexpr std::int64_t kDiffConfirmDelayMs = 30000;

// Rewind confirmation window. PBH applies no wait to rewind (its 7%
// threshold absorbs transients); our 2% threshold needs a short window so
// a reconnecting peer's bitfield/have sync cannot false-ban it, while a
// progress-resetting leech is still caught almost immediately.
constexpr std::int64_t kRewindConfirmDelayMs = 1500;

// Multi-dial subnet prefixes. IPv6 grouping matches PBH (IPV6 prefix length 56).
constexpr int kSubnetV4 = 24;
constexpr int kSubnetV6 = 56;
// Auto range-ban (PBH auto-range-ban ipv6) uses a coarser IPv6 /48 so a whole
// residential prefix is covered and an attacker cannot hide by spreading IPs
// across a handful of /56s. Both masks are applied in classify_peer.
// Distinct IPs of the same subnet connected to the same torrent that are
// tolerated. Ban once the count is *above* these values.
constexpr int kTolerateV4 = 1;
constexpr int kTolerateV6 = 2;

// Minimum number of parsed rules below which a freshly downloaded subscription
// body is assumed malformed/truncated (e.g. a rate-limit or captive page) and is
// discarded so the last known-good cache is kept. The live list normally carries
// ~700 rules, so a healthy body always clears this comfortably.
constexpr std::size_t kMinSubscriptionRules = 50;

// A much smaller list is still accepted when nearly every candidate line
// parses as a CIDR: the live list has shrunk to ~130 rules, and a hard floor
// alone would silently pin us to a stale cache if it shrinks further. A
// captive/rate-limit page fails the ratio test instead.
constexpr std::size_t kMinSubscriptionRulesWithRatio = 10;

// Broadest subscription prefixes accepted. The live list's broadest entries
// are /18 (v4) and /30 (v6); anything dramatically broader (a /0 would ban
// a whole address family) is treated as a malformed/compromised list entry
// and skipped rather than enforced.
constexpr int kBroadestSubscriptionPrefixV4 = 8;
constexpr int kBroadestSubscriptionPrefixV6 = 16;

// How often the subscription is refreshed after the startup fetch. The list
// is regenerated daily; a long-running seeding session must not enforce a
// weeks-old copy.
constexpr int kSubscriptionRefreshIntervalSec = 12 * 60 * 60;

// A failed refresh (network/proxy not ready at startup is the common case)
// retries after this long instead of leaving the cache stale for 12 hours.
constexpr int kSubscriptionRetryIntervalSec = 5 * 60;

// Idle peers (no upload since the last sample, no armed suspicion) are
// sampled with get_peer_info() only every this many ticks. peer_info carries
// a copy of the pieces bitfield, so sampling every peer every second is the
// engine's main steady-state cost; cumulative counters mean a delayed
// sample delays a ban, it cannot evade one.
constexpr int kIdleSampleIntervalTicks = 5;

// Ban TTL: behavior bans expire after 30 days (PBH ban-duration default),
// so a reassigned dynamic IP is not punished forever. Subscription rules
// have no TTL; the periodic refresh replaces them wholesale.
constexpr std::int64_t kBanTtlSec = 30 * 24 * 60 * 60;

// Fast PCB test (PBH fast-pcb-test): once a peer group has downloaded this
// fraction of the torrent from us, disconnect it once and refuse reconnect
// briefly. A leech whose reported progress resets on disconnect is then
// caught by the rewind check on reconnect instead of after a full cycle;
// an honest peer reconnects reporting its real progress and is never
// tested again for this torrent.
constexpr double kFastPcbTestPercentage = 0.10;
constexpr std::int64_t kFastPcbBlockMs = 15000;

// DoS protection (PBH dos-protection): a connection that stays idle this
// long - no meaningful speed, no progress change, no interest either way
// (or a seed) - is dead weight occupying a connection slot; drop it.
constexpr std::int64_t kDosMaxIdleMs = 5 * 60 * 1000;
constexpr int kDosMaxIdleSpeed = 64;   // bytes/s, each direction
// Non-detect (small) torrents only need the idle check, so they sample at
// this slower rate instead of the PCB idle rate.
constexpr int kDosSampleIntervalTicks = 30;
// A connection that has not completed the BT handshake within this many
// ticks is dead weight regardless of torrent state.
constexpr int kHandshakeTimeoutTicks = 300;
// DoS idle/handshake drops also refuse reconnect for this long (PBH
// disconnects the idle connection and bans it for 5 minutes).
constexpr std::int64_t kDosBlockMs = 5 * 60 * 1000;

using AntiLeechDetail::classify_peer;
using AntiLeechDetail::formatIPv4;
using AntiLeechDetail::kExcessiveThreshold;
using AntiLeechDetail::kMinTorrentSizeBytes;
using AntiLeechDetail::peer_identity;
using AntiLeechDetail::torrent_metadata_context;
using AntiLeechDetail::v4HostToBytes;
using AntiLeechDetail::v4ToHost;
using AntiLeechDetail::v6bytes_t;

// Steady monotonic clock in milliseconds, for the confirmation windows.
inline std::int64_t nowMs()
{
    using namespace std::chrono;
    return time_point_cast<milliseconds>(steady_clock::now()).time_since_epoch().count();
}

// Wall-clock epoch seconds, for ban expiry (persisted in the ban cache).
inline std::int64_t nowEpochSec()
{
    using namespace std::chrono;
    return time_point_cast<seconds>(system_clock::now()).time_since_epoch().count();
}

// Ban-list entries carry an expiry (epoch seconds). addBanEntry reports
// whether the entry is newly active (absent or already expired), which is
// what drives the ban-generation bump and the log line; re-banning an
// active entry only extends its expiry.
template <typename Key>
inline bool addBanEntry(std::unordered_map<Key, std::int64_t> &bans, const Key &key
                        , std::int64_t expiry, std::int64_t nowSec)
{
    const auto it = bans.find(key);
    if (it == bans.end())
    {
        bans.emplace(key, expiry);
        return true;
    }
    const bool wasActive = it->second > nowSec;
    it->second = expiry;
    return !wasActive;
}

// Cache-load insert: duplicate lines for one key keep the latest expiry,
// regardless of line order.
template <typename Key>
inline void loadBanEntry(std::unordered_map<Key, std::int64_t> &bans, const Key &key
                         , std::int64_t expiry)
{
    std::int64_t &slot = bans[key];
    slot = std::max(slot, expiry);
}

template <typename Key>
inline bool banEntryActive(const std::unordered_map<Key, std::int64_t> &bans, const Key &key
                           , std::int64_t nowSec)
{
    const auto it = bans.find(key);
    return (it != bans.end()) && (it->second > nowSec);
}

// Fast PCB test trigger: first time the group's computed progress crosses
// the threshold, and not while a progress-fraud suspicion is already
// counting down (that path bans outright).
// Progress-rewind suspicion: reported progress fell more than the
// threshold below the highest progress the peer was observed reporting.
inline bool isProgressRewind(float peakReportedProgress, float progress)
{
    return (peakReportedProgress >= 0.0f)
        && ((static_cast<double>(peakReportedProgress) - progress) > kRewindMaxDiff);
}

inline bool shouldFastPcbTest(bool alreadyTested, double computedProgress, bool diffArmed)
{
    return !alreadyTested && !diffArmed && (computedProgress >= kFastPcbTestPercentage);
}

// One idle sample for DoS protection. Interest either way means the
// connection is wanted - including a seed we are interested in but that
// is currently choking us - so only a mutually uninterested, silent
// connection counts as idle.
inline bool isIdleSample(int upSpeed, int downSpeed, bool anyInterest)
{
    return (upSpeed <= kDosMaxIdleSpeed) && (downSpeed <= kDosMaxIdleSpeed) && !anyInterest;
}

// A subscribed CIDR (IP-network) range, as parsed from the BCR rule list.
struct subnet_v4
{
    std::uint32_t net = 0;      // network address, already masked
    std::uint32_t mask = 0;     // prefix mask
    int prefix = 0;             // 0..32
};

struct subnet_v6
{
    v6bytes_t net {};           // network bytes, already masked
    std::uint8_t prefix = 0;    // 0..128
};

inline std::uint32_t v4Mask(int prefix)
{
    return prefix <= 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
}

inline void maskV6(v6bytes_t &b, int prefix)
{
    if (prefix >= 128)
        return;
    const int full = prefix / 8;
    const int rem = prefix % 8;
    for (int i = full; i < 16; ++i)
        b[i] = 0;
    if (rem)
        b[full] = static_cast<unsigned char>(b[full] & static_cast<unsigned char>(0xFFu << (8 - rem)));
}

// Expand a 64-bit most-significant-half key (e.g. a /48 or /56 subnet derived in
// classify_peer) back into a 128-bit byte container, so a numeric ban key can be
// rendered as an IPv6 network string for the ban cache. Only used for (re)serialising
// the cache, never on a hot path.
inline v6bytes_t v6HiToBytes(std::uint64_t hi)
{
    v6bytes_t b {};
    for (int i = 0; i < 8; ++i)
        b[i] = static_cast<unsigned char>(hi >> (56 - 8 * i));
    return b;
}

// One node of the binary prefix trie. `banned` marks the end of an inserted
// rule (its network bits up to that node are the CIDR). Nodes live in a flat
// arena owned by subnet_trie: children are 0-based indices into that arena, so
// child[] holds a uint32 rather than a pointer. 0 means "no such child" and is
// also the root's own index, but the root is never referable as a child, so the
// sentinel never collides. At 12 bytes this packs ~5x more nodes per cache
// line than the pointer layout it replaced (24B).
struct trie_node
{
    std::uint32_t child[2] = {0, 0};
    bool banned = false;
};

// Binary prefix trie: CIDR containment in O(prefix bits), independent of the
// number of rules. A rule is stored by walking only its `prefix` leading bits;
// a query walks the peer address bits and reports a hit when any node on the
// path is a rule terminal. All nodes share one contiguous std::vector (index 0
// is the always-present root), so building a snapshot is a single geometric
// allocation sequence instead of one heap allocation + a recursive free per
// node, and every query walks strictly adjacent cache lines. Reclamation is the
// vector's own when a refresh retires the snapshot.
class subnet_trie
{
public:
    subnet_trie() = default;
    subnet_trie(const subnet_trie &) = delete;
    subnet_trie &operator=(const subnet_trie &) = delete;

    // Insert one CIDR. Only the first `prefix` bits of net are consumed; the
    // masked trailing bits (already zero in s4.net/s6.net) are irrelevant.
    void insert(const v6bytes_t &net, int prefix)
    {
        std::uint32_t idx = 0;   // index 0 is the root
        for (int bit = 0; bit < prefix; ++bit)
        {
            const int b = (net[static_cast<unsigned>(bit) >> 3] >> (7 - (bit & 7))) & 1;
            if (!m_nodes[idx].child[b])
            {
                // Store the child index, then grow; the vector may reallocate,
                // but indices survive a reallocation (unlike pointers/refs), so
                // idx stays valid and cache-coherent throughout the walk.
                m_nodes[idx].child[b] = static_cast<std::uint32_t>(m_nodes.size());
                m_nodes.push_back(trie_node{});
            }
            idx = m_nodes[idx].child[b];
        }
        m_nodes[idx].banned = true;
        if (prefix > m_maxDepth)
            m_maxDepth = prefix;   // tightens every later query to the deepest rule
    }

    // true if `addr` is contained by any inserted rule whose prefix length is
    // at most `bits`. Walks at most min(bits, m_maxDepth) nodes (never the rule
    // count): a terminal can only exist at a depth already inserted, so a v4
    // lookup caps at 32 and a v6 lookup stops at the deepest rule instead of
    // trailing the zeros of a stretched address. A /0 rule sets root.banned and
    // is matched by the first check regardless of depth.
    // Note: a /0 rule only sets root.banned and leaves m_maxDepth at 0, so
    // emptiness must also test the root flag, not just the depth.
    bool empty() const noexcept { return (m_maxDepth == 0) && !m_nodes.front().banned; }

    bool contains(const v6bytes_t &addr, int bits) const noexcept
    {
        const trie_node *const base = m_nodes.data();
        const trie_node *n = base;   // index 0 is the root
        if (n->banned)
            return true;   // a /0 rule (whole-family) covers addr
        const int depth = (bits < m_maxDepth) ? bits : m_maxDepth;
        for (int bit = 0; bit < depth && n; ++bit)
        {
            if (n->banned)
                return true;   // a higher-level prefix already covers addr
            const int b = (addr[static_cast<unsigned>(bit) >> 3] >> (7 - (bit & 7))) & 1;
            const std::uint32_t c = n->child[b];
            n = c ? base + c : nullptr;
        }
        return n && n->banned;
    }

private:
    int m_maxDepth = 0;
    std::vector<trie_node> m_nodes = {trie_node{}};   // index 0 is the always-present root
};

// An immutable snapshot of the subscribed CIDR rules (one trie per family plus
// their persistence mirrors). It is built in full on the refresh thread and
// swapped into the state as a whole, so the network thread always reads either
// the previous snapshot or the new one - never a half-parsed mix. All fields are
// const-free by convention and only mutated before the snapshot is published.
struct subscription_data
{
    subnet_trie trieV4;
    subnet_trie trieV6;
    std::vector<subnet_v4> v4;   // persistence mirror (c4 cache lines)
    std::vector<subnet_v6> v6;   // persistence mirror (c6 cache lines)
};

// Parse one BCR line into a v4 or v6 CIDR. Returns 1 = v4 filled, 2 = v6
// filled, 0 = unparseable (caller should skip the line). Parsing is strict:
// a malformed prefix ("1.2.3.4/abc", "1.2.3.4/33", "1.2.3.4/") rejects the
// whole line instead of silently degrading to a /32 host ban, and prefixes
// broader than kBroadestSubscriptionPrefix* are rejected so a malformed or
// compromised list cannot ban a whole address family.
inline int parseCIDR(const QString &token, subnet_v4 &s4, subnet_v6 &s6)
{
    const QString t = token.trimmed();
    if (t.isEmpty())
        return 0;

    QString netPart = t;
    int prefix = -1;
    const int slash = t.indexOf(QLatin1Char('/'));
    if (slash >= 0)
    {
        netPart = t.left(slash);
        // Parse the prefix digits in place, avoiding a temporary QString.
        // The accumulator is capped at 1000 so a garbage token such as
        // ".../999...9" cannot overflow it; the range check below then
        // rejects it instead of clamping it into a plausible prefix.
        int acc = 0;
        bool valid = false;
        for (int i = slash + 1, n = t.size(); i < n; ++i)
        {
            const int d = t.at(i).digitValue();
            if (d < 0) { valid = false; break; }
            acc = std::min(1000, acc * 10 + d);
            valid = true;
        }
        if (!valid)
            return 0;
        prefix = acc;
    }

    lt::address addr;
    try
    {
        addr = lt::make_address(netPart.toStdString());
    }
    catch (const std::exception &)
    {
        return 0;
    }

    // Normalize IPv4-mapped IPv6 rules to the v4 rule they denote, matching
    // classify_peer's normalization of peer addresses.
    const peer_identity ident = classify_peer(addr);
    if (!ident.ok)
        return 0;

    if (ident.v4)
    {
        // A mapped rule may carry the v6 prefix length (::ffff:192.0.2.0/120
        // is the /24); fold it to the v4 length it denotes.
        if (addr.is_v6() && (prefix >= 96))
            prefix -= 96;
        if (prefix < 0) prefix = 32;
        if ((prefix < kBroadestSubscriptionPrefixV4) || (prefix > 32))
            return 0;
        s4.prefix = prefix;
        s4.mask = v4Mask(prefix);
        s4.net = ident.host & s4.mask;
        return 1;
    }

    if (prefix < 0) prefix = 128;
    if ((prefix < kBroadestSubscriptionPrefixV6) || (prefix > 128))
        return 0;
    s6.net = ident.bytes;
    maskV6(s6.net, prefix);
    s6.prefix = static_cast<std::uint8_t>(prefix);
    return 2;
}

// Parse one CIDR token and append it to `sub`: the trie is the query structure
// and the vector is the serialisation mirror, so both are always updated
// together. `wantKind` restricts the accepted family (1 = IPv4, 2 = IPv6), 0
// accepts either. Returns the family appended, or 0 when the token was skipped.
// The single entry point keeps loadBanCache() and parseSubscriptionBody()
// aligned - the cache used to carry two hand-copied variants of this code.
inline int addRule(subscription_data &sub, const QString &token, int wantKind = 0)
{
    subnet_v4 s4;
    subnet_v6 s6;
    const int kind = parseCIDR(token, s4, s6);
    if ((kind == 0) || ((wantKind != 0) && (kind != wantKind)))
        return 0;
    if (kind == 1)
    {
        sub.v4.push_back(s4);
        sub.trieV4.insert(v4HostToBytes(s4.net), s4.prefix);
    }
    else
    {
        sub.v6.push_back(s6);
        sub.trieV6.insert(s6.net, s6.prefix);
    }
    return kind;
}

// Per torrent + IP-group tracked facts (kept across reconnects so a cyclic
// downloader cannot defeat us by disconnecting and reconnecting at 0%).
struct peer_track
{
    // Cumulative bytes we have ever (admittedly) uploaded to this group of IPs
    // for this torrent, summed across connections. This is PBH's "tracking
    // uploaded increase total": it makes the excess/progress checks immune to
    // per-connection counter resets.
    std::int64_t statusUploaded = 0;

    // Highest *non-zero* progress this group ever reported. PBH never stores
    // 0.0 so a reconnecting seeder's transient 0% cannot poison the record.
    // Keeping the maximum (not the last report) is what makes the rewind
    // check step-proof: dropping in increments below the threshold still
    // accumulates against the peak.
    float maxReportProgress = -1.0f;

    // Fast PCB test already performed for this group on this torrent.
    bool fastPcbTestDone = false;
};

// Drop duplicate rules from the persistence mirrors (the tries already
// deduplicate by construction). Applied to a freshly parsed subscription
// and to the cache-loaded initial snapshot, whose mirror may carry
// duplicates written by older versions - left in place they would inflate
// the plausibility guard's current-rule count and reject every refresh.
inline void dedupSubscriptionMirrors(subscription_data &sub)
{
    const auto dedup = [](auto &rules, auto keyOf) {
        std::sort(rules.begin(), rules.end()
                  , [&](const auto &a, const auto &b) { return keyOf(a) < keyOf(b); });
        rules.erase(std::unique(rules.begin(), rules.end()
                                , [&](const auto &a, const auto &b) { return keyOf(a) == keyOf(b); })
                    , rules.end());
    };
    dedup(sub.v4, [](const subnet_v4 &r) {
        return (static_cast<std::uint64_t>(r.net) << 8) | static_cast<std::uint64_t>(r.prefix);
    });
    dedup(sub.v6, [](const subnet_v6 &r) {
        return std::pair(r.net, r.prefix);
    });
}

// Confirmation-window timer for one suspicion on one connection (PBH
// "ban-delay window"). Timers are per-connection and per-check: sharing one
// timer between the difference and rewind checks let each check clear the
// other's suspicion every tick, so a 0%-rewind could never confirm; sharing
// across connections of one IP-group let an honest connection clear a
// cheating one's timer the same way.
struct suspicion_timer
{
    // Steady-clock ms when the suspicion was first observed; 0 = not armed.
    // (A clock sample of exactly 0 only delays the window by one tick.)
    std::int64_t sinceMs = 0;

    // Arm on first observation; true once it has persisted long enough.
    bool confirm(std::int64_t now, std::int64_t windowMs)
    {
        if (sinceMs == 0)
        {
            sinceMs = now;
            return false;
        }
        return (now - sinceMs) >= windowMs;
    }

    void clear() { sinceMs = 0; }
    bool armed() const { return sinceMs != 0; }
};

// Multi-dial membership helpers, shared by the v4 (/24 -> host) and v6
// (/56 -> hashed address) counters. Both maps are keyed
// subnet -> (identity -> live connection count).

// Add one live connection to `subnet` and report whether the subnet now holds
// *more* than `tolerance` distinct identities - i.e. the multi-dial signal.
// Incrementing and counting share the single map probe the caller already needs.
template <typename Key, typename Id>
inline bool addMember(std::unordered_map<Key, std::unordered_map<Id, int>> &subnets
               , const Key &subnet, const Id &id, int tolerance)
{
    auto &members = subnets[subnet];
    ++members[id];
    return members.size() > static_cast<std::size_t>(tolerance);
}

// Drop one live connection, pruning the entry once its last member left.
// find() only: disconnecting must never re-create maps that were pruned after
// their last member left, otherwise the tables would grow without bound over a
// long session. A drained subnet map is pruned too, so future lookups stay small.
template <typename Key, typename Id>
inline void removeMember(std::unordered_map<Key, std::unordered_map<Id, int>> &subnets
                  , const Key &subnet, const Id &id)
{
    const auto sit = subnets.find(subnet);
    if (sit == subnets.end())
        return;
    const auto it = sit->second.find(id);
    if (it != sit->second.end())
    {
        if (--it->second <= 0)
            sit->second.erase(it);
    }
    if (sit->second.empty())
        subnets.erase(sit);
}

// Per-torrent detection state. Lives in behavior_state::torrents, indexed
// directly by torrentId (see below).
struct per_torrent_state
{
    // PCB tracking: ip-group -> track
    std::unordered_map<std::uint64_t, peer_track> track;

    // multi-dial membership: subnet -> (ip identity -> live conn count)
    std::unordered_map<std::uint32_t, std::unordered_map<std::uint32_t, int>> subnetsV4;
    std::unordered_map<std::uint64_t, std::unordered_map<std::uint64_t, int>> subnetsV6;

    // Fast PCB test: ip-group -> monotonic ms until which reconnects are
    // refused. Entries expire lazily on lookup.
    std::unordered_map<std::uint64_t, std::int64_t> tempBlocked;
};

// Shared, cross-torrent anti-leech state. Only ever modified by plugin
// callbacks, all of which run on the single libtorrent network thread, so no
// locking is required.
struct behavior_state
{
    // Per-torrent state indexed directly by torrentId. Ids are dense and
    // sequential (peer_behavior_monitor::m_nextId++), so a vector replaces the
    // three torrent-keyed hash maps: every per-tick access drops from two
    // nested hashes (outer torrentId + inner key) to one bounds check plus a
    // pointer dereference, with far better locality for torrents with many peers.
    // Each slot is heap-allocated: a vector reallocation only moves the owning
    // unique_ptrs, never the state itself, so a cached peer_track * stays valid
    // by construction (no reliance on unordered_map move semantics).
    // Lifetime convention: ids are never recycled and slots are never erased
    // or moved (id == index must hold, and live peer plugins may cache node
    // pointers into a slot). A removed torrent's slot is simply left behind:
    // an untouched slot costs one null pointer. Do not "reclaim" with
    // erase/move; that would invalidate both the index mapping and cached
    // peer_track * anchors.
    std::vector<std::unique_ptr<per_torrent_state>> torrents;

    // Global ban lists: key -> expiry epoch seconds (kBanTtlSec from the
    // ban, persisted in the ban cache; expired entries are pruned by the
    // monitor and ignored on lookup).
    std::unordered_map<std::uint32_t, std::int64_t> bannedExact;      // v4 exact host
    std::unordered_map<std::uint32_t, std::int64_t> bannedSubnet30;   // v4 /30 (auto range-ban)
    std::unordered_map<std::uint32_t, std::int64_t> bannedSubnet24;   // v4 /24 (multi-dial)
    std::unordered_map<std::uint64_t, std::int64_t> bannedSubnet48;   // v6 /48 (auto range-ban)
    std::unordered_map<std::uint64_t, std::int64_t> bannedSubnet56;   // v6 /56 (multi-dial)

    // Network IP-set rules (subscribed CIDRs, e.g. PBH-BTN/BTN-Collected-Rules),
    // published as immutable snapshots: the app thread swaps in a fully built
    // snapshot, the network thread reads it through a hazard-pointer guard
    // (see peer_snapshot.hpp). Replaced snapshots are reclaimed promptly
    // instead of accumulating until shutdown, which matters now that the
    // subscription refreshes periodically.
    //
    // Behavior note: the fetch is asynchronous, so the subscription may be
    // empty for the first moments after startup (no local cache yet, refresh
    // still in flight); the cache-loaded snapshot is used in the meantime.
    AntiLeechDetail::published_snapshot<subscription_data> subscription {new subscription_data()};

    // DoS drops: ip-group -> monotonic ms until which reconnects are
    // refused on every torrent (PBH bans the idle IP for 5 minutes).
    // Expired entries are pruned by the monitor. The family is part of
    // the key: a v4 host and a v6 prefix can share the same 64-bit value.
    struct temp_block_key
    {
        bool v4;
        std::uint64_t group;
        bool operator==(const temp_block_key &) const = default;
    };
    struct temp_block_key_hash
    {
        std::size_t operator()(const temp_block_key &k) const noexcept
        {
            return std::hash<std::uint64_t> {}(k.group ^ (k.v4 ? 0x9E3779B97F4A7C15ULL : 0));
        }
    };
    std::unordered_map<temp_block_key, std::int64_t, temp_block_key_hash> tempBlockedGlobal;

    // Bumped whenever a ban set actually grows (network thread only). Peer
    // plugins cache their isBanned() verdict against it, so the steady-state
    // per-tick check is a comparison instead of hash lookups + a trie walk.
    std::uint64_t banGeneration = 0;

    behavior_state()
    {
        // Size the tables once so steady-state operation never pays a rehash:
        // the ban lists only grow, and a few hundred torrents is the norm.
        torrents.reserve(128);
        bannedExact.reserve(2048);
        bannedSubnet30.reserve(1024);
        bannedSubnet24.reserve(256);
        bannedSubnet48.reserve(1024);
        bannedSubnet56.reserve(256);
    }

    // Get-or-create on the network thread (the only thread that touches
    // `torrents`). Growth is monotonic; a slot is materialised on first use,
    // and later reallocations never move the heap state behind a cached pointer.
    per_torrent_state &torrentState(std::uint32_t id)
    {
        if (id >= torrents.size())
            torrents.resize(static_cast<std::size_t>(id) + 1);
        auto &slot = torrents[id];
        if (!slot)
            slot = std::make_unique<per_torrent_state>();
        return *slot;
    }

    per_torrent_state *findTorrent(std::uint32_t id) noexcept
    {
        return ((id < torrents.size()) && torrents[id]) ? torrents[id].get() : nullptr;
    }

    const per_torrent_state *findTorrent(std::uint32_t id) const noexcept
    {
        return ((id < torrents.size()) && torrents[id]) ? torrents[id].get() : nullptr;
    }

};

// ---- peer plugin ------------------------------------------------
class peer_behavior_plugin final : public lt::peer_plugin
{
public:
    peer_behavior_plugin(std::shared_ptr<behavior_state> state, std::uint32_t torrentId
                         , std::shared_ptr<torrent_metadata_context> ctx, lt::peer_connection_handle ph)
        : m_state(std::move(state))
        , m_ctx(std::move(ctx))
        , m_torrentId(torrentId)
        , m_peer(ph)
        // The address cannot change on a live link, so classify once, here,
        // from the endpoint: handshake/request enforcement and the ban check
        // then need no peer_info at all.
        , m_identity(classify_peer(ph.remote().address()))
    {
    }

    bool on_handshake(lt::span<char const>) override
    {
        m_handshakeSeen = true;
        enforceAtConnect();
        return true;
    }

    bool on_extension_handshake(lt::bdecode_node const &) override
    {
        // Metadata may have resolved since the BT handshake.
        enforceAtConnect();
        return true;
    }

    bool on_request(lt::peer_request const &) override
    {
        // Swallow requests from a banned peer instead of letting it download
        // until the next tick notices. The verdict is generation-cached, so
        // this is a comparison on the hot path. attachIfEnforced() covers a
        // magnet whose metadata resolved after the handshake.
        if (!m_attached || !m_state)
            return false;
        if ((m_registered || attachIfEnforced(true))
                && (isBanned(m_identity) || isTempBlocked(m_identity)))
        {
            disconnectNow();
            return true;
        }
        return false;
    }

    void tick() override
    {
        ++m_tickCount;
        if (!m_attached || !m_state)
            return;
        // DoS protection, handshake stage: a connection that never
        // completes the BT handshake occupies a slot forever otherwise.
        // Gated like every other enforcement: unresolved magnets and
        // private torrents are never policed, and must not produce a
        // global temp-block either.
        if (!m_handshakeSeen && (m_tickCount > kHandshakeTimeoutTicks)
                && attachIfEnforced(false))
        {
            LogMsg(u"行为反吸血: 断开握手超时连接 (IP: %1, 种子ID: %2)"_s
                       .arg(QString::fromStdString(m_peer.remote().address().to_string()))
                       .arg(m_torrentId)
                   , Log::INFO);
            dosDrop();
            return;
        }
        if (m_peer.is_disconnecting())
        {
            // Dropped by the gate plugin (or libtorrent itself): park
            // instead of sampling a closing connection.
            m_attached = false;
            return;
        }

        // Metadata resolution belongs to the torrent plugin (its tick(), with
        // handshake/new_connection() as immediate fallbacks); this peer only
        // reads the shared m_ctx. While a magnet's metadata is pending - or
        // forever if it never arrives - the plugin sleeps, and a private
        // magnet is never policed. `enforce` folds the metadata/private
        // gates into one boolean; small torrents stay enforced (membership +
        // self-ban) and only skip PCB math via `detect`.
        if (!m_registered)
        {
            // Membership (multi-dial accounting) starts at the first tick
            // after the handshake, as it did before handshake enforcement
            // existed: a peer that vanishes during the handshake, or that
            // the gate drops there, never counts toward a subnet ban.
            if (!attachIfEnforced(m_handshakeSeen))
                return;
            if (isBanned(m_identity) || isTempBlocked(m_identity))
            {
                disconnectNow();
                return;
            }
            if (m_handshakeSeen)
                sampleAndDetect();
            return;
        }

        if (isBanned(m_identity) || isTempBlocked(m_identity))
        {
            disconnectNow();
            return;
        }
        if (m_sampleCountdown > 0)
        {
            --m_sampleCountdown;
            return;
        }
        sampleAndDetect();
    }

    void on_disconnect(const boost::system::error_code &) override
    {
        if (!m_state)
            return;

        // Sample the final upload counter before releasing membership: the
        // bytes sent since the last tick (or during a connection too short
        // to ever tick) still count toward the cumulative tracking, and an
        // excess-download ban earned in that last interval still lands for
        // the next reconnect. get_peer_info() is safe here: libtorrent calls
        // on_disconnect() from inside disconnect() while the connection and
        // its torrent association are still alive; the is_valid() check
        // covers a torrent that is already gone.
        if (m_identity.ok && m_ctx->detect
                && m_peer.associated_torrent().is_valid())
        {
            lt::peer_info info;
            m_peer.get_peer_info(info);
            peer_track &trk = tracked(m_identity);
            accumulateUpload(trk, info.total_upload);
            const float progress = std::clamp(info.progress, 0.0f, 1.0f);
            if ((progress > 0.0f) && (progress > trk.maxReportProgress))
                trk.maxReportProgress = progress;
            if ((trk.statusUploaded > m_ctx->size)
                    && (trk.statusUploaded > m_ctx->allowedExcess))
                banExact(m_identity, "Excess download", false);
        }

        if (m_registered)
        {
            // find() only: disconnecting must never re-create maps that were
            // pruned after their last member left. removeMember() prunes both
            // the drained ip entry and the drained subnet entry.
            if (per_torrent_state *const tor = m_state->findTorrent(m_torrentId))
            {
                if (m_identity.v4)
                    removeMember(tor->subnetsV4, m_identity.subnet24, m_identity.host);
                else
                    removeMember(tor->subnetsV6, m_identity.v6mult, m_identity.v6id);
            }
            m_registered = false;
        }
        m_attached = false;
    }

private:
    // Resolve metadata (cheap once known) and classify if needed; with
    // `register` also join multi-dial membership. Ban enforcement at
    // handshake time deliberately does not register (see tick()). Returns
    // false while the torrent is unresolved, private, or the peer has no
    // usable IP identity yet - the caller retries on the next event rather
    // than ignoring the peer forever on a placeholder address.
    bool attachIfEnforced(bool reg)
    {
        m_ctx->ensureResolved();
        if (!m_ctx->enforce)
            return false;
        if (!m_identity.ok)
            m_identity = classify_peer(m_peer.remote().address());
        if (!m_identity.ok)
            return false;
        if (reg)
            registerMembership(m_identity);
        return true;
    }

    void enforceAtConnect()
    {
        if (!m_attached || !m_state)
            return;
        if (attachIfEnforced(false) && (isBanned(m_identity) || isTempBlocked(m_identity)))
            disconnectNow();
    }

    // Fast PCB test reconnect refusal. Checked separately from isBanned():
    // the verdict expires on its own clock, so it must not enter the
    // generation-cached ban verdict.
    static behavior_state::temp_block_key tempBlockKey(const peer_identity &ident)
    {
        return {ident.v4, ident.groupKey()};
    }

    bool isTempBlocked(const peer_identity &ident)
    {
        const std::int64_t now = nowMs();
        if (!m_state->tempBlockedGlobal.empty())
        {
            const auto it = m_state->tempBlockedGlobal.find(tempBlockKey(ident));
            if (it != m_state->tempBlockedGlobal.end())
            {
                if (it->second > now)
                    return true;
                m_state->tempBlockedGlobal.erase(it);
            }
        }
        per_torrent_state *const tor = m_state->findTorrent(m_torrentId);
        if (!tor || tor->tempBlocked.empty())
            return false;
        const auto it = tor->tempBlocked.find(ident.groupKey());
        if (it == tor->tempBlocked.end())
            return false;
        if (it->second <= now)
        {
            tor->tempBlocked.erase(it);
            return false;
        }
        return true;
    }

    // DoS drop: disconnect and refuse reconnect globally for kDosBlockMs.
    void dosDrop()
    {
        if (m_identity.ok)
            m_state->tempBlockedGlobal[tempBlockKey(m_identity)] = nowMs() + kDosBlockMs;
        disconnectNow();
    }

    void sampleAndDetect()
    {
        lt::peer_info info;
        m_peer.get_peer_info(info);
        // PCB detections only on detect-sized torrents; the DoS idle check
        // runs on every enforced torrent.
        const bool active = m_ctx->detect && runDetections(info, m_identity);
        if (m_attached)
            checkIdle(info);
        if (active)
        {
            m_sampleCountdown = 0;
        }
        else
        {
            // Next idle sample on this peer's phase slot, so idle peers stay
            // spread across ticks instead of re-synchronizing whenever a
            // group of them goes idle at the same time.
            const int interval = m_ctx->detect ? kIdleSampleIntervalTicks
                                               : kDosSampleIntervalTicks;
            const std::uint64_t phase = m_identity.v4 ? m_identity.host : m_identity.v6id;
            const int slot = static_cast<int>(phase % interval);
            const int now = m_tickCount % interval;
            // tick() decrements before sampling, so aim one tick early
            // to land exactly on the slot.
            m_sampleCountdown = (slot - now - 1 + interval) % interval;
        }
    }

    void registerMembership(const peer_identity &ident)
    {
        if (m_registered)
            return;

        m_identity = ident;
        m_registered = true;

        // A subnet's membership only changes at connect/disconnect, so the
        // multi-dial check runs exactly once - right after incrementing.
        // Multi-dial blocking: too many distinct IPs of one subnet attached
        // to the same torrent means one user hogging connections -> nuke it.
        per_torrent_state &tor = m_state->torrentState(m_torrentId);
        if (ident.v4)
        {
            if (addMember(tor.subnetsV4, ident.subnet24, ident.host, kTolerateV4))
                banSubnetV4(ident.subnet24);
        }
        else if (addMember(tor.subnetsV6, ident.v6mult, ident.v6id, kTolerateV6))
        {
            banSubnetV6(ident.v6mult);
        }
    }

    // DoS protection: drop a connection that has been idle (no speed, no
    // progress change, no interest either way or a seed) for kDosMaxIdleMs.
    // Sampled at the idle rate, so the speed test is instantaneous-at-sample
    // rather than a true average; five minutes of consecutive idle samples
    // is the signal either way. Not a ban: the peer may reconnect.
    void checkIdle(const lt::peer_info &info)
    {
        if (info.flags & lt::peer_info::handshake)
            return;
        const bool anyInterest = (info.flags & lt::peer_info::interesting)
            || (info.flags & lt::peer_info::remote_interested);
        const bool idle = isIdleSample(info.up_speed, info.down_speed, anyInterest);
        const float progress = std::clamp(info.progress, 0.0f, 1.0f);
        const std::int64_t now = nowMs();
        if (!idle || (std::abs(progress - m_idleProgress) >= 0.00001f))
        {
            m_idleSinceMs = now;
            m_idleProgress = progress;
            return;
        }
        if ((m_idleSinceMs != 0) && ((now - m_idleSinceMs) > kDosMaxIdleMs))
        {
            LogMsg(u"行为反吸血: 断开长期空闲连接 (IP: %1, 种子ID: %2)"_s
                       .arg(QString::fromStdString(m_peer.remote().address().to_string()))
                       .arg(m_torrentId)
                   , Log::INFO);
            dosDrop();
        }
    }

    // Stable per-connection anchor into the cross-reconnect PCB tracking map.
    // The (torrentId, ip-group) pair never changes for this plugin and
    // nothing ever erases from `track`, so resolve the entry once and reuse
    // the pointer instead of probing the map on every sample.
    peer_track &tracked(const peer_identity &ident)
    {
        if (!m_trk)
            m_trk = &m_state->torrentState(m_torrentId).track[ident.groupKey()];
        return *m_trk;
    }

    // Self-ban check, cached against the ban generation and the subscription
    // snapshot identity: while neither changes, the verdict for this fixed
    // address cannot change either.
    bool isBanned(const peer_identity &ident)
    {
        const std::uint64_t generation = m_state->banGeneration;
        // Keyed on the snapshot generation, not its address: a reclaimed
        // snapshot's address can be reused by its successor (ABA).
        const std::uint64_t subGeneration = m_state->subscription.generation();
        if (m_banVerdictValid && (generation == m_banGeneration)
                && (subGeneration == m_banSubscriptionGeneration))
            return m_banVerdict;

        const std::int64_t nowSec = nowEpochSec();
        bool banned = false;
        if (ident.v4)
        {
            banned = banEntryActive(m_state->bannedExact, ident.host, nowSec)
                || banEntryActive(m_state->bannedSubnet30, ident.subnet30, nowSec)
                || banEntryActive(m_state->bannedSubnet24, ident.subnet24, nowSec);
        }
        else
        {
            banned = banEntryActive(m_state->bannedSubnet56, ident.v6mult, nowSec)
                || banEntryActive(m_state->bannedSubnet48, ident.v6arb, nowSec);
        }

        if (!banned)
        {
            // Subscribed CIDRs: hazard-guarded walk of the immutable
            // snapshot, bounded by the deepest inserted rule.
            auto guard = m_state->subscription.read();
            if (guard)
            {
                const subnet_trie &trie = ident.v4 ? guard->trieV4 : guard->trieV6;
                banned = !trie.empty() && trie.contains(ident.bytes, ident.v4 ? 32 : 128);
            }
        }

        m_banVerdict = banned;
        m_banGeneration = generation;
        m_banSubscriptionGeneration = subGeneration;
        m_banVerdictValid = true;
        return banned;
    }

    // Fold this connection's upload counter into the group cumulative total
    // (PBH "tracking uploaded increase total"). Survives per-connection
    // counter resets, so a cyclic downloader cannot defeat the checks by
    // disconnecting/reconnecting at 0%. Returns the bytes added.
    std::int64_t accumulateUpload(peer_track &trk, std::int64_t cur)
    {
        const std::int64_t delta = m_hasPrevTotal
            ? ((cur >= m_lastUpload) ? (cur - m_lastUpload) : cur)
            : cur;
        trk.statusUploaded += delta;
        m_lastUpload = cur;
        m_hasPrevTotal = true;
        return delta;
    }

    // Returns true while the peer is actively uploading or under suspicion
    // (sample every tick), false when idle (sample at the reduced rate).
    bool runDetections(const lt::peer_info &info, const peer_identity &ident)
    {
        // PBH hands peers still in the handshake the "handshaking" pass;
        // their reported progress (0) is not yet trustworthy.
        if (info.flags & lt::peer_info::handshake)
        {
            m_diffTimer.clear();
            m_rewindTimer.clear();
            return true;
        }

        // The steady clock is only sampled when a suspicion threshold is
        // actually crossed: healthy peers never pay for it.
        std::int64_t now = 0;
        bool nowSampled = false;
        const auto nowLazy = [&]() -> std::int64_t
        {
            if (!nowSampled)
            {
                now = nowMs();
                nowSampled = true;
            }
            return now;
        };

        const float progress = std::clamp(info.progress, 0.0f, 1.0f);
        peer_track &trk = tracked(ident);
        const std::int64_t uploadDelta = accumulateUpload(trk, info.total_upload);

        // Capture the historical peak BEFORE folding in this sample, then
        // raise it. 0% is never stored, so a reconnecting seeder's transient
        // 0% cannot poison the record.
        const float peakProgress = trk.maxReportProgress;
        if ((progress > 0.0f) && (progress > trk.maxReportProgress))
            trk.maxReportProgress = progress;

        // ---- (1) Excess download (PBH excessiveClient) -------------------
        // Cumulative uploads against the precomputed ceiling
        // (max(torrentSize, minimumSize) x threshold, exactly like PBH).
        if ((trk.statusUploaded > m_ctx->size)
                && (trk.statusUploaded > m_ctx->allowedExcess))
        {
            m_diffTimer.clear();
            m_rewindTimer.clear();
            banExact(ident, "Excess download");
            return true;
        }

        // PBH isUploadingToPeer: only judge a peer we are uploading to. A
        // suspicion does not persist across an idle gap either.
        const bool uploading = (info.total_upload > 0) || (info.up_speed > 0);
        if (!uploading)
        {
            m_diffTimer.clear();
            m_rewindTimer.clear();
            return uploadDelta > 0;
        }

        // Reciprocal multiply instead of a division: identical within a unit
        // in the last place, far below the 2% suspicion threshold.
        const double computedProgress = static_cast<double>(trk.statusUploaded) * m_ctx->invSize;

        // ---- (2) Under-reported progress (PBH differenceTest) -----------
        // The confirmation window absorbs a brief transient (a fast peer's
        // reported progress catching up to our upload count) while a
        // sustained under-report eventually exceeds the window and is
        // banned. "Reported >= computed" is the behaving case and clears
        // only this check's timer.
        if ((computedProgress - progress) > kMaxProgressDiff)
        {
            if (m_diffTimer.confirm(nowLazy(), kDiffConfirmDelayMs))
            {
                m_diffTimer.clear();
                banExact(ident, "Progress fraud");
                return true;
            }
        }
        else
        {
            m_diffTimer.clear();
        }

        // ---- (3) Progress rewind (PBH progressRewind) -------------------
        // Against the historical peak, so step-wise rewinding accumulates.
        // Every rewind suspicion waits out the confirmation window: a
        // reconnecting peer's bitfield/have messages can legitimately take
        // a moment to bring its reported progress back to the peak, whether
        // the transient report is 0% or merely low.
        if (isProgressRewind(peakProgress, progress))
        {
            if (m_rewindTimer.confirm(nowLazy(), kRewindConfirmDelayMs))
            {
                m_rewindTimer.clear();
                banExact(ident, "Progress rewind");
                return true;
            }
        }
        else
        {
            m_rewindTimer.clear();
        }

        // ---- (4) Fast PCB test -------------------------------------------
        // Disconnect once at the threshold and refuse reconnect briefly:
        // a progress-resetting leech is caught by the rewind check above
        // on reconnect, an honest peer reports its real progress and
        // passes. The reported peak is deliberately NOT raised to the
        // computed progress (PBH records only observed progress): computed
        // progress is our upload byte count, not something the peer ever
        // reported, and mixing the two could rewind-ban an honest peer
        // whose progress reporting lags after reconnect.
        if (shouldFastPcbTest(trk.fastPcbTestDone, computedProgress, m_diffTimer.armed()))
        {
            trk.fastPcbTestDone = true;
            m_state->torrentState(m_torrentId).tempBlocked[ident.groupKey()]
                = nowLazy() + kFastPcbBlockMs;
            LogMsg(u"行为反吸血: 快速 PCB 测试断开 (IP: %1, 种子ID: %2)"_s
                       .arg(QString::fromStdString(m_peer.remote().address().to_string()))
                       .arg(m_torrentId)
                   , Log::INFO);
            disconnectNow();
            return true;
        }

        return (uploadDelta > 0) || (info.up_speed > 0)
            || m_diffTimer.armed() || m_rewindTimer.armed();
    }

    void banExact(const peer_identity &ident, const char *reason, bool disconnect = true)
    {
        const std::int64_t nowSec = nowEpochSec();
        const std::int64_t expiry = nowSec + kBanTtlSec;
        bool newlyBanned = false;
        if (ident.v4)
        {
            newlyBanned = addBanEntry(m_state->bannedExact, ident.host, expiry, nowSec);
            // auto range-ban: also cover the neighbouring /30 (v4)
            newlyBanned = addBanEntry(m_state->bannedSubnet30, ident.subnet30, expiry, nowSec) || newlyBanned;
        }
        else
        {
            // auto range-ban: also cover the neighbouring /48 (v6)
            newlyBanned = addBanEntry(m_state->bannedSubnet48, ident.v6arb, expiry, nowSec);
        }

        if (newlyBanned)
        {
            ++m_state->banGeneration;
            LogMsg(u"行为反吸血: 封禁 Peer (原因: %1, IP: %2, 种子ID: %3)"_s
                       .arg(QString::fromUtf8(reason))
                       .arg(QString::fromStdString(m_peer.remote().address().to_string()))
                       .arg(m_torrentId)
                   , Log::WARNING);
        }

        if (disconnect)
            disconnectNow();
    }

    void banSubnetV4(std::uint32_t subnet24)
    {
        const std::int64_t nowSec = nowEpochSec();
        const std::int64_t expiry = nowSec + kBanTtlSec;
        if (!addBanEntry(m_state->bannedSubnet24, subnet24, expiry, nowSec))
            return;
        ++m_state->banGeneration;

        if (const per_torrent_state *tor = m_state->findTorrent(m_torrentId))
        {
            const auto sit = tor->subnetsV4.find(subnet24);
            if (sit != tor->subnetsV4.end())
            {
                for (const auto &kv : sit->second)
                {
                    addBanEntry(m_state->bannedExact, kv.first, expiry, nowSec);
                    addBanEntry(m_state->bannedSubnet30, kv.first & 0xFFFFFFFCu, expiry, nowSec);
                }
            }
        }

        LogMsg(u"行为反吸血: 多拨封禁 整个 /%1 网段 (子网: %2/24)"_s
                   .arg(kSubnetV4)
                   .arg(formatIPv4(subnet24))
               , Log::WARNING);

        disconnectNow();
    }

    void banSubnetV6(std::uint64_t subnet56)
    {
        const std::int64_t nowSec = nowEpochSec();
        if (!addBanEntry(m_state->bannedSubnet56, subnet56, nowSec + kBanTtlSec, nowSec))
            return;
        ++m_state->banGeneration;

        LogMsg(u"行为反吸血: 多拨封禁 整个 /%1 网段 (IP: %2)"_s
                   .arg(kSubnetV6)
                   .arg(QString::fromStdString(m_peer.remote().address().to_string()))
               , Log::WARNING);

        disconnectNow();
    }

    // Ask libtorrent to drop the connection and park this plugin: the peer
    // may survive a few more ticks, and those ticks must not repeat the ban
    // lookup, get_peer_info() (libtorrent asserts on it once a connection is
    // closing) or the disconnect request. Membership is still released by
    // on_disconnect(), which keys off m_registered, not off this flag.
    void disconnectNow()
    {
        if (!m_attached)   // already requested: the peer is on its way out
            return;
        m_attached = false;
        m_peer.disconnect(boost::asio::error::connection_refused, lt::operation_t::bittorrent, lt::disconnect_severity_t{0});
    }

    std::shared_ptr<behavior_state> m_state;
    std::shared_ptr<torrent_metadata_context> m_ctx;
    const std::uint32_t m_torrentId;
    lt::peer_connection_handle m_peer;
    peer_identity m_identity;
    std::int64_t m_lastUpload = 0;   // last observed total_upload on this connection
    peer_track *m_trk = nullptr;     // cached PCB-track slot for this connection
    suspicion_timer m_diffTimer;
    suspicion_timer m_rewindTimer;
    std::uint64_t m_banGeneration = 0;
    std::uint64_t m_banSubscriptionGeneration = 0;
    int m_sampleCountdown = 0;
    int m_tickCount = 0;
    std::int64_t m_idleSinceMs = 0;   // DoS idle tracking
    float m_idleProgress = -1.0f;
    bool m_hasPrevTotal = false;     // whether m_lastUpload is meaningful yet
    bool m_registered = false;
    bool m_handshakeSeen = false;
    bool m_attached = true;          // cleared once a disconnect has been requested
    bool m_banVerdict = false;
    bool m_banVerdictValid = false;
};

// ---- torrent plugin ---------------------------------------------
class peer_behavior_torrent_plugin final : public lt::torrent_plugin
{
public:
    peer_behavior_torrent_plugin(std::shared_ptr<behavior_state> state, std::uint32_t torrentId
                                 , std::shared_ptr<torrent_metadata_context> ctx)
        : m_state(std::move(state))
        , m_torrentId(torrentId)
        , m_ctx(std::move(ctx))
    {
    }

    std::shared_ptr<lt::peer_plugin> new_connection(lt::peer_connection_handle const &ph) override
    {
        // Immediate fallback so a connection (e.g. on a torrent whose metadata
        // is already known, or one that arrived right before this connect)
        // resolves without waiting for the next tick. Idempotent and cheap once
        // sizeKnown is set.
        m_ctx->ensureResolved();
        return std::make_shared<peer_behavior_plugin>(m_state, m_torrentId, m_ctx, ph);
    }

    // Central resolution point: one per-torrent re-probe per second (instead of
    // one per peer) while a magnet's metadata is pending. Once resolved this is
    // just a single bool test and the shared handle is already released.
    void tick() override
    {
        m_ctx->ensureResolved();
    }

private:
    std::shared_ptr<behavior_state> m_state;
    const std::uint32_t m_torrentId;
    std::shared_ptr<torrent_metadata_context> m_ctx;
};

// Subscription-refresh bookkeeping, shared between the monitor, the queued
// refresh kick-off and the download callback. Keeping it in a shared struct
// means neither callback captures the monitor itself: a callback already
// running on the app thread can then never race the monitor's destruction
// on libtorrent's session-terminate thread.
struct subscription_fetch_state
{
    // Seconds until the next refresh; written by the app thread (fetch
    // outcome), counted down by on_tick() on the network thread.
    std::atomic<int> countdown = kSubscriptionRefreshIntervalSec;
    std::atomic<bool> inFlight = false;   // app thread only in practice
};

// ---- session plugin ---------------------------------------------
class peer_behavior_monitor final : public lt::plugin
{
public:
    peer_behavior_monitor()
        : m_state(std::make_shared<behavior_state>())
        , m_fetch(std::make_shared<subscription_fetch_state>())
    {
        // Last-known bans (incl. last subscription) first, then refresh the
        // network IP-set rules from the remote source, and keep refreshing
        // periodically: the list is regenerated daily and a seeding session
        // can run for weeks. If a fetch fails we keep whatever we have.
        loadBanCache();
        fetchSubscription(m_state, m_fetch, m_ctx.get());
    }

    lt::feature_flags_t implemented_features() override
    {
        return lt::plugin::tick_feature;
    }

    // Once per second on the network thread. Periodic refresh is counted
    // here rather than with a QTimer: this monitor is destroyed on
    // libtorrent's session-terminate thread, where destroying a QTimer with
    // app-thread affinity would be unsafe. The fetch itself is queued back
    // to the app thread through m_ctx.
    void on_tick() override
    {
        // Prune expired bans once a minute so TTL expiry takes effect in a
        // long-running session, not just across restarts; the generation
        // bump makes peer plugins re-evaluate their cached verdicts.
        if (++m_pruneCountdown >= 60)
        {
            m_pruneCountdown = 0;
            pruneExpiredBans();
        }
        if (m_fetch->countdown.fetch_sub(1, std::memory_order_relaxed) > 1)
            return;
        m_fetch->countdown.store(kSubscriptionRefreshIntervalSec, std::memory_order_relaxed);
        QMetaObject::invokeMethod(m_ctx.get(),
            [state = m_state, fetch = m_fetch, ctx = m_ctx] {
                fetchSubscription(state, fetch, ctx.get());
            }, Qt::QueuedConnection);
    }

    ~peer_behavior_monitor() override
    {
        // Runs from SessionImpl::~SessionImpl while the lt::session and its
        // network threads are already being torn down (after pause() and resume
        // data save), so a single synchronous disk write here is safe and sees
        // the final ban state.
        saveBanCache();
    }

    std::shared_ptr<lt::torrent_plugin> new_torrent(lt::torrent_handle const &th, client_data) override
    {
        // Private torrents whose metadata is already known are skipped outright.
        // A magnet / URL-seed add has no torrent_file() yet, so its privateness
        // and size are unknowable here; we attach a shared metadata context and
        // resolve them lazily (once) on the network thread. That covers magnets
        // / RSS magnet URLs and still keeps the private-tracker exemption intact
        // as soon as the metadata lands.
        const auto tf = th.torrent_file();
        if (tf && tf->priv())
            return nullptr;
        auto ctx = std::make_shared<torrent_metadata_context>(th);
        if (tf)
            ctx->ensureResolved();   // fully-known torrent: no lazy work later
        return std::make_shared<peer_behavior_torrent_plugin>(m_state, m_nextId++, std::move(ctx));
    }

private:
    void pruneExpiredBans()
    {
        const std::int64_t nowSec = nowEpochSec();
        bool removed = false;
        const auto prune = [&](auto &bans) {
            for (auto it = bans.begin(); it != bans.end();)
            {
                if (it->second <= nowSec)
                {
                    it = bans.erase(it);
                    removed = true;
                }
                else
                {
                    ++it;
                }
            }
        };
        prune(m_state->bannedExact);
        prune(m_state->bannedSubnet30);
        prune(m_state->bannedSubnet24);
        prune(m_state->bannedSubnet48);
        prune(m_state->bannedSubnet56);
        if (removed)
            ++m_state->banGeneration;

        // Fast PCB temp-blocks expire lazily on lookup; sweep the ones
        // whose group never reconnected so the maps stay bounded.
        const std::int64_t nowMsValue = nowMs();
        for (auto it = m_state->tempBlockedGlobal.begin(); it != m_state->tempBlockedGlobal.end();)
            it = (it->second <= nowMsValue) ? m_state->tempBlockedGlobal.erase(it) : std::next(it);
        for (const auto &slot : m_state->torrents)
        {
            if (!slot)
                continue;
            for (auto it = slot->tempBlocked.begin(); it != slot->tempBlocked.end();)
                it = (it->second <= nowMsValue) ? slot->tempBlocked.erase(it) : std::next(it);
        }
    }

    // Ban persistence (read once at startup; written once at orderly shutdown).
    // Plain text, one <kind> <ip> [expiry-epoch-sec] per line. Ban lines
    // carry their TTL expiry; legacy lines without one are given a fresh
    // TTL on load. Subscription (c4/c6) lines have no expiry:
    //   v4   203.0.113.5   (exact IPv4 host)
    //   s30  203.0.113.4   (banned /30)
    //   s24  203.0.113.0   (banned /24, multi-dial)
    //   v6a  2001:db8::   (banned /48, auto range-ban; host bits already zeroed)
    //   v6m  2001:db8::   (banned /56, multi-dial; host bits already zeroed)
    //   c4   192.0.2.0/24  (subscribed IPv4 CIDR; parts[1] is not a bare IP)
    //   c6   2001:db8::/32 (subscribed IPv6 CIDR; parts[1] is not a bare IP)
    void loadBanCache()
    {
        const Path dir = specialFolderLocation(SpecialFolder::Data);
        if (dir.isEmpty())
            return;

        const Path file = dir / Path(QStringLiteral("behavior_ban_cache.txt"));
        QFile in(file.toString());
        if (!in.open(QIODevice::ReadOnly))
            return;

        QTextStream ts(&in);

        // The constructor is the only mutator of the initial snapshot: it
        // runs before the torrent/network thread exists and before the
        // background refresh can publish anything, so filling the snapshot's
        // tries/mirrors here is safe. Refreshes replace it wholesale.
        subscription_data *sub = m_state->subscription.initialMutable();
        while (!ts.atEnd())
        {
            const QStringList parts = ts.readLine().split(QLatin1Char(' '));
            if ((parts.size() < 2) || parts[1].isEmpty())
                continue;

            // CIDR lines store "<network>/<prefix>" in parts[1], which
            // lt::make_address() rejects. They must be dispatched before the
            // bare-IP parse below: otherwise the exception path would `continue`
            // and every cached subscription rule would be silently dropped.
            if (parts[0] == QLatin1String("c4"))
            {
                addRule(*sub, parts[1], 1);      // v4 line: a v6 CIDR in it is ignored
                continue;
            }

            if (parts[0] == QLatin1String("c6"))
            {
                addRule(*sub, parts[1], 2);      // v6 line: a v4 CIDR in it is ignored
                continue;
            }

            peer_identity ident;
            try
            {
                ident = classify_peer(lt::make_address(parts[1].toStdString()));
                if (!ident.ok)
                    continue;
            }
            catch (const std::exception &)
            {
                continue;
            }

            // Optional expiry; a legacy line without one gets a fresh TTL,
            // an already-expired entry is dropped for good.
            bool expiryOk = false;
            std::int64_t expiry = (parts.size() >= 3)
                ? parts[2].toLongLong(&expiryOk)
                : (nowEpochSec() + kBanTtlSec);
            if ((parts.size() >= 3) && (!expiryOk || (expiry <= nowEpochSec())))
                continue;
            // Cap at one TTL from now: a far-future expiry (clock skew when
            // written, hand-edited cache) must not become a permanent ban.
            expiry = std::min(expiry, nowEpochSec() + kBanTtlSec);

            if ((parts[0] == QLatin1String("v4")) && ident.v4)
                loadBanEntry(m_state->bannedExact, ident.host, expiry);
            else if ((parts[0] == QLatin1String("s30")) && ident.v4)
                loadBanEntry(m_state->bannedSubnet30, ident.subnet30, expiry);
            else if ((parts[0] == QLatin1String("s24")) && ident.v4)
                loadBanEntry(m_state->bannedSubnet24, ident.subnet24, expiry);
            else if ((parts[0] == QLatin1String("v6a")) || (parts[0] == QLatin1String("v6m")))
            {
                // Guard against a malformed "v6x <ipv4>" line: classifying an
                // IPv4 would leave the prefix keys at 0 and ban all of IPv6.
                if (!ident.v4)
                {
                    // v6a = ARB /48, v6m = multi-dial /56.
                    if (parts[0] == QLatin1String("v6m"))
                        loadBanEntry(m_state->bannedSubnet56, ident.v6mult, expiry);
                    else
                        loadBanEntry(m_state->bannedSubnet48, ident.v6arb, expiry);
                }
            }
        }
        dedupSubscriptionMirrors(*sub);
    }

    void saveBanCache()
    {
        const Path dir = specialFolderLocation(SpecialFolder::Data);
        if (dir.isEmpty())
            return;

        const Path file = dir / Path(QStringLiteral("behavior_ban_cache.txt"));
        QFile out(file.toString());
        if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate))
            return;

        QTextStream ts(&out);
        const std::int64_t nowSec = nowEpochSec();
        const auto writeV4 = [&](const char *kind, const auto &bans) {
            for (const auto &[key, expiry] : bans)
            {
                if (expiry > nowSec)
                    ts << QString::fromLatin1(kind) << QLatin1Char(' ') << formatIPv4(key)
                       << QLatin1Char(' ') << expiry << '\n';
            }
        };
        const auto writeV6 = [&](const char *kind, const auto &bans) {
            for (const auto &[key, expiry] : bans)
            {
                if (expiry > nowSec)
                    ts << QString::fromLatin1(kind) << QLatin1Char(' ')
                       << QString::fromStdString(lt::address_v6(v6HiToBytes(key)).to_string())
                       << QLatin1Char(' ') << expiry << '\n';
            }
        };
        writeV4("v4", m_state->bannedExact);
        writeV4("s30", m_state->bannedSubnet30);
        writeV4("s24", m_state->bannedSubnet24);
        // v6a = /48 (auto range-ban), v6m = /56 (multi-dial). The stored network
        // string already has its host bits zeroed, so its prefix is self-evident.
        writeV6("v6a", m_state->bannedSubnet48);
        writeV6("v6m", m_state->bannedSubnet56);

        // This runs on libtorrent's session-terminate thread while a fetch
        // callback on the app thread may publish (and reclaim) concurrently,
        // so read through a guard like the network thread does; that reader
        // is stopped by now, keeping the single-hazard-slot assumption.
        auto guard = m_state->subscription.read();
        const subscription_data *sub = guard.get();
        if (!sub)
            return;
        for (const subnet_v4 &s : sub->v4)
            ts << QStringLiteral("c4 ") << formatIPv4(s.net) << QLatin1Char('/') << s.prefix << '\n';
        for (const subnet_v6 &s : sub->v6)
            ts << QStringLiteral("c6 ") << QString::fromStdString(lt::address_v6(s.net).to_string())
               << QLatin1Char('/') << static_cast<int>(s.prefix) << '\n';
    }

    // Kick off an asynchronous fetch of the network IP-set rules (PBH-BTN/BCR
    // combined list) through the app-wide Net::DownloadManager (handles proxy,
    // SSL, timeouts - the same path the app uses for tracker/rules updates).
    // Returns immediately so startup is never blocked; until a successful
    // refresh the snapshot loaded from cache by loadBanCache() stays in effect.
    // The finished callback is anchored to the monitor's context object
    // (auto-disconnected if the monitor is torn down while a download is
    // still in flight) and captures the shared state by value, never the
    // monitor itself. It parses into a fresh snapshot, applies the
    // plausibility guard, and only then publishes it; the replaced snapshot
    // is reclaimed through the hazard-pointer protocol (peer_snapshot.hpp),
    // so a reader still walking it never races a deletion.
    static void fetchSubscription(const std::shared_ptr<behavior_state> &state
                                  , const std::shared_ptr<subscription_fetch_state> &fetch
                                  , QObject *ctx)
    {
        Net::DownloadManager *const mgr = Net::DownloadManager::instance();
        if (!mgr)
        {
            fetch->countdown.store(kSubscriptionRetryIntervalSec, std::memory_order_relaxed);
            return;
        }
        if (fetch->inFlight.exchange(true, std::memory_order_relaxed))
            return;
        // Same proxy policy as tracker-list and GeoIP downloads: the general
        // purpose proxy setting, not a silent direct connection.
        Net::DownloadHandler *const handler = mgr->download(
            Net::DownloadRequest(QStringLiteral("https://bcr.pbh-btn.com/combine/all.txt"))
                .limit(4 * 1024 * 1024),
            Preferences::instance()->useProxyForGeneralPurposes());
        QObject::connect(handler, &Net::DownloadHandler::finished, ctx,
            [state, fetch](const Net::DownloadResult &res) {
                fetch->inFlight.store(false, std::memory_order_relaxed);
                if (res.status != Net::DownloadStatus::Success)
                {
                    fetch->countdown.store(kSubscriptionRetryIntervalSec, std::memory_order_relaxed);
                    LogMsg(QStringLiteral("BehaviorAntiLeech: subscription fetch failed (%1), keeping cached rules")
                               .arg(res.errorString));
                    return;
                }

                auto fresh = std::make_unique<subscription_data>();
                const auto [parsed, candidates] = parseSubscriptionBody(res.data, *fresh);
                // Plausibility, against three failure shapes: a captive or
                // rate-limit page (most lines do not parse), a body of
                // repeated rules (few unique rules after dedup), and a
                // truncated body (unique count collapses versus the list
                // already in force). A legitimately shrinking list passes:
                // it changes gradually between daily regenerations.
                const std::size_t unique = fresh->v4.size() + fresh->v6.size();
                const subscription_data *const current = state->subscription.current();
                const std::size_t currentUnique = current ? (current->v4.size() + current->v6.size()) : 0;
                const bool plausible = (unique >= kMinSubscriptionRulesWithRatio)
                    && (parsed * 10 >= candidates * 9)
                    && ((currentUnique < kMinSubscriptionRules)
                        || (unique * 2 >= currentUnique));
                if (!plausible)
                {
                    fetch->countdown.store(kSubscriptionRetryIntervalSec, std::memory_order_relaxed);
                    LogMsg(QStringLiteral("BehaviorAntiLeech: subscription refresh rejected "
                                          "(%1/%2 lines parsed, %3 unique vs %4 current), keeping cached rules")
                               .arg(parsed).arg(candidates).arg(unique).arg(currentUnique));
                    return;
                }

                const std::size_t v4Count = fresh->v4.size();
                const std::size_t v6Count = fresh->v6.size();
                state->subscription.publish(fresh.release());
                LogMsg(QStringLiteral("BehaviorAntiLeech: subscription refresh applied (%1 v4, %2 v6 CIDRs)")
                           .arg(v4Count).arg(v6Count));
            });
    }

    // Parse a downloaded subscription body into `out`. Returns
    // {parsed, candidates}: CIDRs successfully parsed vs non-comment lines
    // seen, for the plausibility guard in fetchSubscription. Parses into a
    // throwaway snapshot rather than the live state, so a rejected body
    // never disturbs the published snapshot.
    static std::pair<std::size_t, std::size_t> parseSubscriptionBody(const QByteArray &body, subscription_data &out)
    {
        std::size_t parsed = 0;
        std::size_t candidates = 0;
        // Single in-place pass over the raw bytes: no whole-buffer QString copy,
        // no BOM-removal rewrite, and no QStringList of per-line QStrings. Blank
        // and '#' lines are skipped on the raw bytes; only the lines that need
        // parsing are materialized into a small per-line QString.
        const char *p = body.constData();
        const int len = body.size();
        int lineStart = ((len >= 3)
            && (static_cast<unsigned char>(p[0]) == 0xEF)
            && (static_cast<unsigned char>(p[1]) == 0xBB)
            && (static_cast<unsigned char>(p[2]) == 0xBF)) ? 3 : 0; // strip UTF-8 BOM
        while (lineStart < len)
        {
            int eol = lineStart;
            while (eol < len && p[eol] != '\n')
                ++eol;
            int b = lineStart;
            int e = eol;
            if (e > b && p[e - 1] == '\r')         // drop trailing CR
                --e;
            while (b < e && (p[b] == ' ' || p[b] == '\t'))
                ++b;
            while (e > b && (p[e - 1] == ' ' || p[e - 1] == '\t'))
                --e;
            if (e > b && p[b] != '#')   // skip blanks and comment lines
            {
                ++candidates;
                if (addRule(out, QString::fromUtf8(p + b, e - b)) != 0)
                    ++parsed;
            }
            lineStart = eol + 1;
        }

        dedupSubscriptionMirrors(out);
        return {parsed, candidates};
    }

private:
    std::shared_ptr<behavior_state> m_state;
    std::shared_ptr<subscription_fetch_state> m_fetch;
    std::uint32_t m_nextId = 0;
    int m_pruneCountdown = 0;   // network thread only

    // Context/anchor for the Net::DownloadManager callback and for queueing
    // the refresh back to the app thread (qBittorrent compiles with
    // QT_NO_CONTEXTLESS_CONNECT, so a context is mandatory). Shared, with a
    // deleteLater() deleter: this monitor is destroyed on libtorrent's
    // session-terminate thread, so the QObject must neither be destroyed
    // there nor dangle for a queued refresh that outlives the monitor -
    // the queued lambda holds its own reference, and the last release
    // posts the actual deletion to the object's own (app) thread.
    std::shared_ptr<QObject> m_ctx {new QObject()
        , [](QObject *obj) { obj->deleteLater(); }};
};

} // namespace