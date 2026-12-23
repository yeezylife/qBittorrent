#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_set>
#include <utility>

#include <QFile>
#include <QString>
#include <QStringList>

#include <boost/asio/error.hpp>

#include <libtorrent/address.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/extensions.hpp>
#include <libtorrent/peer_connection_handle.hpp>
#include <libtorrent/peer_info.hpp>
#include <libtorrent/torrent_handle.hpp>

#include "base/global.h"
#include "base/logger.h"
#include "base/path.h"
#include "base/profile.h"

#include "peer_blacklist.hpp"
#include "peer_filter.hpp"
#include "peer_snapshot.hpp"
#include "peer_torrent_context.hpp"

// Consolidated peer gate: signature filters (bad / unknown / offline
// downloader / media player), the user whitelist/blacklist files and the
// shadowban list, evaluated by ONE peer plugin per connection.
//
// This replaces the previous stack of 4-6 independent plugins, each of which
// called get_peer_info() for the same events without knowing about the
// others. Consolidation also fixes two ordering bugs the stack could not
// express:
//   * a private magnet (metadata not yet arrived at new_torrent() time) was
//     policed forever, because each plugin checked priv() exactly once,
//     before the answer was knowable. The gate shares a
//     torrent_metadata_context and defers every decision until the metadata
//     resolves; a private torrent is then exempt for good.
//   * the whitelist client-name check ran on the first non-handshake event,
//     which can precede the extension handshake that carries the client
//     name, dropping legitimate whitelisted peers. The gate now checks the
//     peer id at handshake time and only settles the full match once the
//     extension handshake has been seen (or a short grace period expires
//     for peers that never send one).
//
// Shadowban verdicts are cached per connection against the list generation:
// the per-request hot path is one atomic load and a comparison, instead of
// a settings read, a QString conversion and a linear scan per piece request.
// Identities are binary (normalized, IPv4-mapped IPv6 folded to IPv4), so
// textual IPv6 representation differences cannot silently disable a ban.

struct shadowban_list
{
    std::unordered_set<std::uint32_t> v4;
    std::unordered_set<AntiLeechDetail::v6bytes_t, AntiLeechDetail::v6bytes_hash> v6;
};

using shadowban_state = AntiLeechDetail::published_snapshot<shadowban_list>;

// Build a shadowban snapshot from the persisted string list (app thread).
// Unparseable entries are skipped; SessionImpl validates on the way in.
inline shadowban_list *make_shadowban_list(const QStringList &ips)
{
    auto *list = new shadowban_list();
    for (const QString &ip : ips)
    {
        const auto ident = AntiLeechDetail::parse_shadowban_ip(ip);
        if (!ident)
            continue;
        if (ident->v4)
            list->v4.insert(ident->host);
        else
            list->v6.insert(ident->bytes);
    }
    return list;
}

// Canonical text form of a shadowban entry, or an empty string when the
// input is not a usable peer address. The strict syntax gate runs first
// because libtorrent's parser delegates to the OS on some platforms (and
// QHostAddress accepts inet_aton shorthand like "1.2.3" everywhere);
// IPv4-mapped IPv6 then folds to plain IPv4, matching the gate's binary
// identity - so the persisted list, the gate and the peer list all agree
// on one form per address.
inline QString canonical_shadowban_ip(const QString &ip)
{
    const auto ident = AntiLeechDetail::parse_shadowban_ip(ip);
    if (!ident)
        return {};
    return ident->v4 ? AntiLeechDetail::formatIPv4(ident->host)
                     : QString::fromStdString(lt::address_v6(ident->bytes).to_string());
}

inline bool shadowban_contains(const shadowban_list &list, const AntiLeechDetail::peer_identity &ident)
{
    return ident.v4 ? (list.v4.count(ident.host) != 0)
                    : (list.v6.count(ident.bytes) != 0);
}

struct peer_gate_rules
{
    bool banUnknownPeer = false;    // also covers the offline-downloader filter
    bool banBTPlayerPeer = false;
    std::shared_ptr<const peer_filter> blacklist;
    std::shared_ptr<const peer_filter> whitelist;
    // Null when shadowban was disabled at startup (toggling needs a restart,
    // as before). When set, SessionImpl publishes list updates into it.
    std::shared_ptr<shadowban_state> shadowban;
};

namespace PeerGateDetail
{
    inline std::shared_ptr<const peer_filter> load_peer_filter_file(const QString &filename)
    {
        const Path file = specialFolderLocation(SpecialFolder::Data) / Path(filename);
        if (!QFile::exists(file.toString()))
        {
            LogMsg(u"'%1' doesn't exist. The corresponding filter is disabled."_s.arg(filename), Log::NORMAL);
            return nullptr;
        }

        auto filter = std::make_shared<peer_filter>(file.toString());
        if (filter->is_empty())
        {
            LogMsg(u"'%1' has no valid rules. The corresponding filter is disabled."_s.arg(filename), Log::WARNING);
            return nullptr;
        }
        LogMsg(u"'%1' contains %2 valid rules."_s.arg(filename).arg(filter->rules_count()), Log::INFO);
        return filter;
    }
}

class peer_gate_plugin final : public lt::peer_plugin
{
public:
    peer_gate_plugin(std::shared_ptr<const peer_gate_rules> rules
                     , std::shared_ptr<AntiLeechDetail::torrent_metadata_context> ctx
                     , lt::peer_connection_handle peer)
        : m_rules(std::move(rules))
        , m_ctx(std::move(ctx))
        , m_peer(peer)
        , m_identity(AntiLeechDetail::classify_peer(peer.remote().address()))
    {
    }

    bool on_handshake(lt::span<char const>) override
    {
        m_handshakeSeen = true;
        evaluate(Stage::Handshake);
        return true;
    }

    bool on_extension_handshake(lt::bdecode_node const &root) override
    {
        m_extHandshakeSeen = true;
        // libtorrent calls this BEFORE copying the extension handshake's
        // "v" client name into peer_info (bt_peer_connection.cpp), so
        // get_peer_info() here still shows the peer-id-identified name.
        // Read "v" ourselves and prefer it in evaluate().
        if (const auto client = root.dict_find_string_value("v"); !client.empty())
            m_extClientName.assign(client.data(), client.size());
        // Also re-check a peer that already passed on the grace-period
        // deadline: its client name only becomes knowable now.
        evaluate(Stage::Final, true);
        return true;
    }

    bool on_bitfield(lt::bitfield const &) override
    {
        evaluateMidOnce();
        return false;
    }

    bool on_have_all() override
    {
        evaluateMidOnce();
        return false;
    }

    bool on_request(lt::peer_request const &) override
    {
        // A request can arrive before the extension handshake; give the
        // signature/whitelist checks one early shot at it, then only the
        // (cached) shadowban verdict runs per request.
        if (!m_requestEvaluated)
        {
            const bool dropped = evaluate(Stage::Mid);
            // Only count the attempt once metadata was known; before that
            // evaluate() deferred without looking at the peer.
            m_requestEvaluated = m_ctx->sizeKnown;
            if (dropped)
                return true;   // dropped: swallow the request
        }
        // Whitelist verdict still pending the client name (extension
        // handshake not seen, grace period not expired): swallow requests
        // until it settles instead of letting an unverified peer download.
        // A legitimate peer's extension handshake normally follows the BT
        // handshake immediately, so this costs it at most a moment.
        if ((m_state == State::Pending) && m_rules->whitelist && !m_extHandshakeSeen)
            return true;
        return isShadowbanned();
    }

    // Don't send requests to a shadowbanned peer either, so it cannot be
    // used to leech through us.
    bool write_request(lt::peer_request const &) override
    {
        return isShadowbanned();
    }

    void tick() override
    {
        // Never settle before the BT handshake: peer id and client name are
        // not knowable yet, and a connecting peer may still vanish.
        if ((m_state != State::Pending) || !m_handshakeSeen)
            return;
        m_ctx->ensureResolved();
        if (!m_ctx->sizeKnown)
            return;   // magnet metadata still pending: no decision yet
        if (m_ctx->disabled || (++m_ticksPending >= 2))
            evaluate(Stage::Final);
    }

private:
    enum class State { Pending, Passed, Dropped, Exempt };
    enum class Stage { Handshake, Mid, Final };

    void evaluateMidOnce()
    {
        if (!m_midEvaluated)
        {
            evaluate(Stage::Mid);
            m_midEvaluated = m_ctx->sizeKnown;
        }
    }

    // Returns true when the peer has been dropped. `recheckPassed` allows
    // one final re-evaluation of an already-passed peer when its extension
    // handshake arrives after the grace-period deadline.
    bool evaluate(Stage stage, bool recheckPassed = false)
    {
        if ((m_state == State::Dropped) || (m_state == State::Exempt))
            return m_state == State::Dropped;
        if ((m_state == State::Passed) && !recheckPassed)
            return false;

        m_ctx->ensureResolved();
        if (!m_ctx->sizeKnown)
            return false;   // private-or-not not knowable yet: defer
        if (m_ctx->disabled)
        {
            m_state = State::Exempt;   // private torrent: never policed
            return false;
        }

        if (m_peer.is_disconnecting())
        {
            // Another plugin (behavior engine) already dropped this peer;
            // get_peer_info() on a closing connection is not safe to call.
            m_state = State::Dropped;
            return true;
        }

        lt::peer_info info;
        m_peer.get_peer_info(info);
        if (!m_extClientName.empty())
            info.client = m_extClientName;
        if (!m_identity.ok)
            m_identity = AntiLeechDetail::classify_peer(info.ip.address());

        const bool banned = is_bad_peer(info)
            || (m_rules->banUnknownPeer && (is_unknown_peer(info) || is_offline_downloader(info)))
            || (m_rules->banBTPlayerPeer && is_bittorrent_media_player(info))
            || (m_rules->blacklist && m_rules->blacklist->match_peer(info));
        if (banned)
            return drop();

        if (m_rules->whitelist)
        {
            if (m_extHandshakeSeen || (stage == Stage::Final))
            {
                if (!m_rules->whitelist->match_peer(info))
                    return drop();
            }
            else if (!m_rules->whitelist->match_peer_id(info))
            {
                return drop();   // no rule can match this peer id, ever
            }
            else
            {
                return false;    // wait for the client name
            }
        }

        // Signature checks look at the client name too, so only settle as
        // "passed" once it has had a chance to arrive.
        if (m_extHandshakeSeen || (stage == Stage::Final))
            m_state = State::Passed;
        return false;
    }

    bool drop()
    {
        m_state = State::Dropped;
        m_peer.disconnect(boost::asio::error::connection_refused
                          , lt::operation_t::bittorrent, lt::disconnect_severity_t{0});
        return true;
    }

    bool isShadowbanned()
    {
        if (!m_rules->shadowban || (m_state == State::Exempt) || (m_state == State::Dropped))
            return false;
        m_ctx->ensureResolved();
        if (!m_ctx->sizeKnown)
            return false;   // no pieces can flow before metadata anyway
        if (m_ctx->disabled)
        {
            m_state = State::Exempt;
            return false;
        }
        if (!m_identity.ok)
            m_identity = AntiLeechDetail::classify_peer(m_peer.remote().address());
        if (!m_identity.ok)
            return false;

        const std::uint64_t generation = m_rules->shadowban->generation();
        if (m_shadowbanVerdictValid && (generation == m_shadowbanGeneration))
            return m_shadowbanVerdict;

        auto guard = m_rules->shadowban->read();
        m_shadowbanVerdict = guard && shadowban_contains(*guard.get(), m_identity);
        m_shadowbanGeneration = generation;
        m_shadowbanVerdictValid = true;
        return m_shadowbanVerdict;
    }

    std::shared_ptr<const peer_gate_rules> m_rules;
    std::shared_ptr<AntiLeechDetail::torrent_metadata_context> m_ctx;
    lt::peer_connection_handle m_peer;
    AntiLeechDetail::peer_identity m_identity;
    State m_state = State::Pending;
    std::string m_extClientName;
    bool m_handshakeSeen = false;
    bool m_extHandshakeSeen = false;
    bool m_midEvaluated = false;
    bool m_requestEvaluated = false;
    int m_ticksPending = 0;
    bool m_shadowbanVerdict = false;
    bool m_shadowbanVerdictValid = false;
    std::uint64_t m_shadowbanGeneration = 0;
};

class peer_gate_torrent_plugin final : public lt::torrent_plugin
{
public:
    peer_gate_torrent_plugin(std::shared_ptr<const peer_gate_rules> rules
                             , std::shared_ptr<AntiLeechDetail::torrent_metadata_context> ctx)
        : m_rules(std::move(rules))
        , m_ctx(std::move(ctx))
    {
    }

    std::shared_ptr<lt::peer_plugin> new_connection(lt::peer_connection_handle const &peer) override
    {
        m_ctx->ensureResolved();
        return std::make_shared<peer_gate_plugin>(m_rules, m_ctx, peer);
    }

    void tick() override
    {
        m_ctx->ensureResolved();
    }

private:
    std::shared_ptr<const peer_gate_rules> m_rules;
    std::shared_ptr<AntiLeechDetail::torrent_metadata_context> m_ctx;
};

class peer_gate_session_plugin final : public lt::plugin
{
public:
    explicit peer_gate_session_plugin(peer_gate_rules rules)
        : m_rules(std::make_shared<peer_gate_rules>(std::move(rules)))
    {
        // The filter files are read once at startup, as before.
        auto withFiles = std::make_shared<peer_gate_rules>(*m_rules);
        withFiles->blacklist = PeerGateDetail::load_peer_filter_file(QStringLiteral("peer_blacklist.txt"));
        withFiles->whitelist = PeerGateDetail::load_peer_filter_file(QStringLiteral("peer_whitelist.txt"));
        m_rules = std::move(withFiles);
    }

    std::shared_ptr<lt::torrent_plugin> new_torrent(const lt::torrent_handle &th, client_data) override
    {
        // Known-private torrents are skipped outright. A magnet has no
        // torrent_file() yet; attach with a shared context and let the gate
        // defer every decision until the metadata resolves.
        const auto tf = th.torrent_file();
        if (tf && tf->priv())
            return nullptr;
        auto ctx = std::make_shared<AntiLeechDetail::torrent_metadata_context>(th);
        if (tf)
            ctx->ensureResolved();
        return std::make_shared<peer_gate_torrent_plugin>(m_rules, std::move(ctx));
    }

private:
    std::shared_ptr<const peer_gate_rules> m_rules;
};
