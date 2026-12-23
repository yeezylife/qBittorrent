#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <utility>

#include <libtorrent/address.hpp>
#include <libtorrent/extensions.hpp>
#include <libtorrent/socket.hpp>
#include <libtorrent/torrent_handle.hpp>

#include <QString>
#include <QStringList>
#include <QStringView>

#if (LIBTORRENT_VERSION_NUM >= 20000)
using client_data = lt::client_data_t;
#else
using client_data = void *;
#endif

// Shared building blocks for the anti-leech peer plugins: how a peer address
// is classified once per connection, and how a torrent's metadata (size /
// private flag) is resolved lazily for magnets. Both the behavior engine and
// the signature/whitelist/shadowban gate need exactly the same answers, and
// in particular both must agree that a private torrent is never policed -
// including a private magnet whose metadata only arrives after peers have
// already connected.
namespace AntiLeechDetail
{
    // Skip progress-based detection for torrents smaller than this (bytes):
    // too-small torrents leave peers no chance to sync genuine progress.
    constexpr std::int64_t kMinTorrentSizeBytes = 20 * 1024 * 1024;

    // Cumulative uploads beyond torrent size x this factor are excess download.
    constexpr float kExcessiveThreshold = 1.1f;

    constexpr std::uint64_t kFNV1aOffset = 14695981039346656037ULL;
    constexpr std::uint64_t kFNV1aPrime = 1099511628211ULL;

    // FNV-1a 64-bit one-way hash. Used *only* to tell distinct IPv6 addresses
    // apart for counting; not used as a ban identity.
    inline std::uint64_t fnv1a64(const unsigned char *p, std::size_t n)
    {
        std::uint64_t h = kFNV1aOffset;
        for (std::size_t i = 0; i < n; ++i)
        {
            h ^= p[i];
            h *= kFNV1aPrime;
        }
        return h;
    }

    // 128-bit IPv6 byte container (matches boost's address_v6::bytes_type).
    using v6bytes_t = std::array<unsigned char, 16>;

    inline std::uint32_t v4ToHost(const lt::address_v4 &addr)
    {
        const auto b = addr.to_bytes();
        return (static_cast<std::uint32_t>(b[0]) << 24)
             | (static_cast<std::uint32_t>(b[1]) << 16)
             | (static_cast<std::uint32_t>(b[2]) << 8)
             | static_cast<std::uint32_t>(b[3]);
    }

    // Stretch an IPv4 host (b[0] = most-significant octet) into the 128-bit
    // byte container the subscription trie walks. Only the first 4 bytes are
    // meaningful; the high bits of a v4 rule are never walked.
    inline v6bytes_t v4HostToBytes(std::uint32_t host)
    {
        v6bytes_t b {};
        b[0] = static_cast<unsigned char>(host >> 24);
        b[1] = static_cast<unsigned char>(host >> 16);
        b[2] = static_cast<unsigned char>(host >> 8);
        b[3] = static_cast<unsigned char>(host);
        return b;
    }

    // Hash for v6 byte containers in unordered sets. A named type, not a
    // lambda: a lambda in a class definition has internal linkage, which
    // would make the containing type differ between translation units.
    struct v6bytes_hash
    {
        std::size_t operator()(const v6bytes_t &b) const noexcept
        {
            return static_cast<std::size_t>(fnv1a64(b.data(), b.size()));
        }
    };

    inline QString formatIPv4(std::uint32_t v)
    {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u"
                      , (v >> 24) & 0xFFu, (v >> 16) & 0xFFu, (v >> 8) & 0xFFu, v & 0xFFu);
        return QString::fromLatin1(buf);
    }

    // Per-IP address classification. v4 keeps the full 32-bit host (/32 PCB
    // identity) plus its /24 and /30; v6 keeps the masked high 64-bit half as
    // the /56 PCB/multi-dial group, a /48 for the auto range-ban, a
    // full-address hash to tell distinct addresses apart for the multi-dial
    // counter, and the raw bytes for the trie / shadowban set.
    struct peer_identity
    {
        bool ok = false;
        bool v4 = false;

        std::uint32_t host = 0;        // full IPv4 address (/32 PCB identity)
        std::uint32_t subnet24 = 0;    // IPv4 /24
        std::uint32_t subnet30 = 0;    // IPv4 /30
        std::uint64_t v6mult = 0;      // IPv6 /56 subnet (PCB identity + multi-dial grouping)
        std::uint64_t v6arb = 0;       // IPv6 /48 subnet (auto range-ban)
        std::uint64_t v6id = 0;        // IPv6 identity (hashed full address)
        v6bytes_t bytes {};            // raw address in the 128-bit container (stretched v4 / full v6)

        // Key of the cross-reconnect PCB tracking map. v4 hosts and v6 /56
        // prefixes share one 64-bit key space; IPv4-mapped IPv6 addresses are
        // normalized to v4 in classify_peer(), so the only remaining collision
        // would be a genuine ::/64 address, which is never a real peer.
        std::uint64_t groupKey() const noexcept { return v4 ? host : v6mult; }
    };

    inline peer_identity classify_peer(const lt::address &addr)
    {
        peer_identity out;
        v6bytes_t v6 {};
        bool isV6 = false;
        if (addr.is_v6())
        {
            v6 = addr.to_v6().to_bytes();
            // IPv4-mapped IPv6 (::ffff:a.b.c.d) is the same peer as the plain
            // IPv4 address. Without normalization every mapped peer would
            // share group key 0, one multi-dial subnet and one /48 ban.
            const bool mapped = std::all_of(v6.begin(), v6.begin() + 10
                                            , [](unsigned char c) { return c == 0; })
                && (v6[10] == 0xFF) && (v6[11] == 0xFF);
            if (!mapped)
                isV6 = true;
        }

        if (!isV6)
        {
            const std::uint32_t host = addr.is_v4() ? v4ToHost(addr.to_v4())
                : ((static_cast<std::uint32_t>(v6[12]) << 24)
                   | (static_cast<std::uint32_t>(v6[13]) << 16)
                   | (static_cast<std::uint32_t>(v6[14]) << 8)
                   | static_cast<std::uint32_t>(v6[15]));
            // 0.0.0.0 is what libtorrent leaves in a peer_info that was never
            // filled (e.g. the connection handle expired). It is never a real
            // peer, so it must not enter membership accounting nor ban lists.
            if (host == 0)
                return out;
            out.ok = true;
            out.v4 = true;
            out.host = host;
            out.subnet30 = host & 0xFFFFFFFCu;
            out.subnet24 = host & 0xFFFFFF00u;
            out.bytes = v4HostToBytes(host);
        }
        else
        {
            std::uint64_t hi = 0;
            for (int i = 0; i < 8; ++i)
                hi = (hi << 8) | v6[i];
            // The whole ::/64 block (unspecified, loopback, ...) would share
            // group key 0, one multi-dial subnet and one /48 ban with every
            // other such address. It is never a routable peer identity.
            if (hi == 0)
                return out;
            out.ok = true;
            out.v4 = false;
            out.v6mult = hi & 0xFFFFFFFFFFFFFF00ULL;     // /56 (PCB identity + multi-dial subnet)
            out.v6arb = hi & 0xFFFFFFFFFFFF0000ULL;      // /48 (auto range-ban)
            out.v6id = fnv1a64(v6.data(), 16);
            out.bytes = v6;
        }
        return out;
    }

    // Four plain decimal octets, nothing else: no sign, whitespace, leading
    // zeros or shorthand. Character-level validation, so no locale or
    // parser quirks can widen what counts as an octet.
    inline bool has_strict_ipv4_syntax(const QStringView text)
    {
        int separators = 0;
        int digits = 0;
        int value = 0;
        bool leadingZero = false;
        const auto octetOk = [&] {
            return (digits > 0) && (value <= 255) && !(leadingZero && (digits > 1));
        };
        for (const QChar c : text)
        {
            if (c == u'.')
            {
                if (!octetOk())
                    return false;
                ++separators;
                digits = 0;
                value = 0;
                leadingZero = false;
            }
            else if ((c >= u'0') && (c <= u'9'))
            {
                if (++digits > 3)
                    return false;
                if (digits == 1)
                    leadingZero = (c == u'0');
                value = (value * 10) + (c.unicode() - u'0');
            }
            else
            {
                return false;
            }
        }
        return (separators == 3) && octetOk();
    }

    // Syntax gate applied before lt::make_address(), which delegates to the
    // OS parser: on Windows that parser accepts inet_aton shorthand
    // ("192.0.2" -> 192.0.0.2), so an entry could silently denote a
    // different address than the one written. IPv4 entries and the
    // dotted-quad tail of mixed IPv6 forms ("::ffff:192.0.2.1") must be
    // strict dotted quads; the rest of an IPv6 literal may only contain
    // hex digits, colons and dots, leaving group structure to
    // make_address(), which has no shorthand ambiguity there.
    inline bool has_strict_ip_literal_syntax(const QString &ip)
    {
        const qsizetype lastColon = ip.lastIndexOf(u':');
        if (lastColon < 0)
            return has_strict_ipv4_syntax(ip);
        for (const QChar c : ip)
        {
            const bool hex = ((c >= u'0') && (c <= u'9'))
                    || ((c >= u'a') && (c <= u'f'))
                    || ((c >= u'A') && (c <= u'F'));
            if (!hex && (c != u':') && (c != u'.'))
                return false;
        }
        const QStringView view = ip;
        const QStringView tail = view.mid(lastColon + 1);
        return !tail.contains(u'.') || has_strict_ipv4_syntax(tail);
    }

    // The one way shadowban entries are parsed: strict syntax gate, then
    // libtorrent, then binary identity classification. Callers cannot
    // forget the gate because there is no other entry point.
    inline std::optional<peer_identity> parse_shadowban_ip(const QString &ip)
    {
        if (!has_strict_ip_literal_syntax(ip))
            return std::nullopt;
        lt::error_code ec;
        const lt::address addr = lt::make_address(ip.toStdString(), ec);
        if (ec)
            return std::nullopt;
        const auto ident = AntiLeechDetail::classify_peer(addr);
        if (!ident.ok)
            return std::nullopt;
        return ident;
    }

    // Whether any stored shadowban entry denotes this peer. Entries go
    // through the same strict parser as the gate, so a legacy shorthand
    // entry the gate skips ("192.0.2") cannot make the peer list display
    // some other address (192.0.0.2) as shadowbanned.
    inline bool shadowban_entries_match(const peer_identity &peer, const QStringList &entries)
    {
        if (!peer.ok)
            return false;
        return std::any_of(entries.cbegin(), entries.cend()
                           , [&peer](const QString &ip) {
                                 const auto entry = parse_shadowban_ip(ip);
                                 return entry && (entry->v4 == peer.v4)
                                         && (peer.v4 ? (entry->host == peer.host)
                                                     : (entry->bytes == peer.bytes));
                             });
    }

    // Per-torrent shared metadata state. A magnet / URL-seed torrent is
    // attached before its metadata arrives, when torrent_file() is null and
    // neither the size nor the private flag is known. The torrent plugin
    // and every peer plugin of one torrent share a single instance (the
    // gate and the behavior engine each hold their own, with identical
    // semantics) so that a peer which connected before the metadata
    // arrived is not frozen at size 0, and the torrent cannot dodge (or
    // wrongly lose) the private-tracker exemption. All callbacks run on
    // the single libtorrent network thread, so this is plain, non-atomic
    // data.
    struct torrent_metadata_context
    {
        explicit torrent_metadata_context(lt::torrent_handle h)
            : handle(std::move(h))
        {
        }

        // Resolve metadata at most once. After the first successful
        // resolution the hot path is a single boolean test with no handle
        // lookup, and the torrent handle is dropped (the torrent's lifetime
        // is already pinned by its plugin). Until then (magnet, metadata
        // pending) it re-probes torrent_file().
        void ensureResolved()
        {
            if (sizeKnown)                          // steady-state: one bool read
                return;
            const auto tf = handle.torrent_file();
            if (!tf)                                // magnet: metadata still pending
                return;
            disabled = tf->priv();                  // never police private trackers
            size = tf->total_size();
            // Precompute everything the per-tick path derives from `size`,
            // once: the reciprocal turns the progress division into a
            // multiply, `allowedExcess` folds the max()+threshold math.
            // Two gates: `enforce` lets a torrent take part in membership +
            // ban enforcement (including small torrents); `detect` adds the
            // minimum-size gate and only guards the PCB progress math.
            invSize = (size > 0) ? (1.0 / static_cast<double>(size)) : 0.0;
            allowedExcess = static_cast<std::int64_t>(
                static_cast<double>(std::max(size, kMinTorrentSizeBytes)) * kExcessiveThreshold);
            enforce = !disabled;
            detect = enforce && (size >= kMinTorrentSizeBytes);
            sizeKnown = true;
            handle = {};                            // resolved: release the handle
        }

        lt::torrent_handle handle;
        std::int64_t size = 0;
        std::int64_t allowedExcess = 0;   // size-derived excess-download ceiling
        double invSize = 0.0;             // 1.0 / size, for division-free progress
        bool sizeKnown = false;
        bool disabled = false;            // private torrent: never policed
        bool enforce = false;             // == sizeKnown && !disabled
        bool detect = false;              // enforce && size >= minimum: run PCB detections
    };
}
