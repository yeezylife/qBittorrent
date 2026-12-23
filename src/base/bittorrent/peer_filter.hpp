#pragma once

#include <algorithm>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <QFileInfo>
#include <QRegularExpression>
#include <QString>

#include <libtorrent/peer_info.hpp>

#include "base/global.h"
#include "base/logger.h"

// User-maintained peer whitelist/blacklist rules, one rule per line:
//   <peer-id regex> <client-name regex>
// Both expressions must match (the peer id is matched against its first
// 8 bytes). Blank lines, '#' comment lines and trailing '#' comments
// are ignored.
class peer_filter
{
public:
    explicit peer_filter(const QString &filter_file)
    {
        const QString log_tag = QFileInfo(filter_file).fileName();

        std::ifstream ifs(filter_file.toStdString());
        std::string line;
        int lineNumber = 0;
        while (std::getline(ifs, line))
        {
            ++lineNumber;
            std::istringstream iss(line);
            std::string peer_id, client, extra;
            if (!(iss >> peer_id))
                continue;   // blank line
            if (peer_id.starts_with('#'))
                continue;   // comment line
            // A trailing '#' comment is allowed; any other extra token
            // means the rule is malformed.
            if (!(iss >> client) || ((iss >> extra) && !extra.starts_with('#')))
            {
                LogMsg(u"'%1': malformed rule at line %2, ignoring rule"_s
                           .arg(log_tag).arg(lineNumber), Log::WARNING);
                continue;
            }

            QRegularExpression peer_id_re(QString::fromStdString(peer_id));
            QRegularExpression client_re(QString::fromStdString(client));

            const auto msg_tmpl = u"'%1': invalid %2 matching expression '%3' detected at line %4, ignoring rule"_s;
            if (!peer_id_re.isValid())
                LogMsg(msg_tmpl.arg(log_tag).arg(u"peer id"_s)
                           .arg(peer_id_re.pattern()).arg(lineNumber), Log::WARNING);
            if (!client_re.isValid())
                LogMsg(msg_tmpl.arg(log_tag).arg(u"client name"_s)
                           .arg(client_re.pattern()).arg(lineNumber), Log::WARNING);
            if (!peer_id_re.isValid() || !client_re.isValid())
                continue;

            peer_id_re.optimize();
            client_re.optimize();
            m_filters.push_back({std::move(peer_id_re), std::move(client_re)});
        }
    }

    // Full match: peer id and client name. The client name is only known
    // once the extension handshake has arrived (or libtorrent identified the
    // client from the peer id), so callers that run earlier must use
    // match_peer_id() and re-check with this once the name is available.
    bool match_peer(const lt::peer_info &info) const
    {
        const QString peer_id = QString::fromLatin1(info.pid.data(), 8);
        const QString client = QString::fromStdString(info.client);
        return std::any_of(m_filters.begin(), m_filters.end()
                           , [&](const rule &r) {
                                 return r.peerId.match(peer_id).hasMatch()
                                     && r.client.match(client).hasMatch();
                             });
    }

    // Peer-id-only match, for the handshake stage where the client name is
    // not known yet. A failure here is final (no rule can match this peer);
    // a pass still needs the full match later.
    bool match_peer_id(const lt::peer_info &info) const
    {
        const QString peer_id = QString::fromLatin1(info.pid.data(), 8);
        return std::any_of(m_filters.begin(), m_filters.end()
                           , [&](const rule &r) { return r.peerId.match(peer_id).hasMatch(); });
    }

    bool is_empty() const { return m_filters.empty(); }
    int rules_count() const { return static_cast<int>(m_filters.size()); }

private:
    struct rule
    {
        QRegularExpression peerId;
        QRegularExpression client;
    };

    std::vector<rule> m_filters;
};
