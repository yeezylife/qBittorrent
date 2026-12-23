/*
 * Bittorrent Client using Qt and libtorrent.
 * Copyright (C) 2025  Mike Tzou (Chocobo1)
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 * In addition, as a special exception, the copyright holders give permission to
 * link this program with the OpenSSL project's "OpenSSL" library (or with
 * modified versions of it that use the same license as the "OpenSSL" library),
 * and distribute the linked executables. You must obey the GNU General Public
 * License in all respects for all of the code used other than "OpenSSL".  If you
 * modify file(s), you may extend this exception to your version of the file(s),
 * but you are not obligated to do so. If you do not wish to do so, delete this
 * exception statement from your version.
 */

#include <algorithm>
#include <cstring>
#include <string>

#include <QBitArray>
#include <QTemporaryFile>
#include <QHostAddress>
#include <QTest>

#include "base/bittorrent/peer_behavior_anti_leech.hpp"
#include "base/bittorrent/peer_blacklist.hpp"
#include "base/bittorrent/peer_filter_plugin.hpp"
#include "base/bittorrent/peerinfo.h"
#include "base/logger.h"
#include "base/net/geoipmanager.h"

using namespace Qt::Literals::StringLiterals;

namespace
{
    struct SnapshotTracked
    {
        static inline int destroyed = 0;
        ~SnapshotTracked() { ++destroyed; }
    };

    lt::peer_info makePeer(const QString &ip = u"1.2.3.4"_s, const int port = 6881
            , const std::string &client = {}, const std::string &peerId = {})
    {
        lt::peer_info info;
        info.ip = decltype(info.ip)(lt::make_address(ip.toStdString()), static_cast<unsigned short>(port));
        info.client = client;
        // peer_info::pid is a fixed-size (160 bit) peer_id and the filters only
        // look at its first 8 bytes.
        std::memcpy(info.pid.data(), peerId.data(), std::min<std::size_t>(8, peerId.size()));
        return info;
    }
}

// Regression test for the startup crash (0xc0000005) reported in
// qBittorrent-Enhanced-Edition 5.2.3.10 / 5.2.4.10.
//
// The geo-IP filters are invoked from libtorrent's thread while the session is
// still restoring, i.e. before Application has had a chance to construct the
// GeoIPManager singleton on the main thread. The filters used to dereference
// `Net::GeoIPManager::instance()` (null at that point) unconditionally, which
// crashed inside GeoIPManager::lookup().
//
// The test reproduces that ordering: it calls the filters while no
// GeoIPManager exists (nothing ever calls GeoIPManager::initInstance()), and
// asserts that the filters neither crash nor apply the country-based rules,
// while the country-independent rules keep working.
class TestPeerFilter final : public QObject
{
    Q_OBJECT
    Q_DISABLE_COPY_MOVE(TestPeerFilter)

public:
    TestPeerFilter() = default;

private slots:
    void initTestCase()
    {
        // LogMsg() needs the Logger singleton that the application would
        // otherwise set up. It does not need a QCoreApplication.
        Logger::initInstance();
    }

    void cleanupTestCase()
    {
        Logger::freeInstance();
    }

    void testGeoIPManagerIsMissing() const
    {
        // Precondition of this test: the singleton is only created by
        // GeoIPManager::initInstance(), which a unit test never calls.
        QVERIFY(Net::GeoIPManager::instance() == nullptr);
    }

    void testLookupWithoutManagerReturnsEmpty() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);
        QVERIFY(PeerFilterDetail::lookup_peer_country(makePeer()).isEmpty());
    }

    void testBadPeerPeerIdRuleStillApplies() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);

        // The PeerID based detection does not depend on GeoIP ...
        QVERIFY(is_bad_peer(makePeer(u"1.2.3.4"_s, 6881, "client", "-XL0012-")));
    }

    void testBadPeerGlobalRuleStillApplies() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);

        // ... and the signature based (country independent) rules of this fork
        // must keep working without the database too. This used to crash when
        // the country was looked up first.
        QVERIFY(is_bad_peer(makePeer(u"1.2.3.4"_s, 6881, "dt/torrent 1.0", "-AA0000-")));
        QVERIFY(!is_bad_peer(makePeer(u"1.2.3.4"_s, 6881, "qBittorrent/5.2.4", "-AA0000-")));
    }

    void testUnknownPeerIsSkipped() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);
        QVERIFY(!is_unknown_peer(makePeer(u"1.2.3.4"_s, 6881, "Unknown 1.0", "-AA0000-")));
    }

    void testOfflineDownloaderIsSkipped() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);

        // Both rules require a country code, so neither can match here.
        QVERIFY(!is_offline_downloader(makePeer(u"1.2.3.4"_s, 65000, "Transmission 4.0.0", "-AA0000-")));
        QVERIFY(!is_offline_downloader(makePeer(u"1.2.3.4"_s, 6881, "libtorrent", "-LT1220-")));
    }

    void testMediaPlayerFilterIsUnaffected() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);
        QVERIFY(is_bittorrent_media_player(makePeer(u"1.2.3.4"_s, 6881, "StellarPlayer", "-AA0000-")));
    }

    // The difference and rewind checks each own a confirmation timer.
    // They used to share one, and each check cleared the other's suspicion
    // every tick, so a 0%-progress rewind could never confirm.
    void testSuspicionTimersAreIndependent() const
    {
        suspicion_timer diff;
        suspicion_timer rewind;
        QVERIFY(!diff.confirm(1000, 1500));
        QVERIFY(!rewind.confirm(1000, 1500));
        diff.clear();   // difference check behaving must not disarm rewind
        QVERIFY(rewind.confirm(2600, 1500));
        QVERIFY(!diff.armed());
        QVERIFY(!diff.confirm(2600, 1500));   // re-arms from scratch
        QVERIFY(diff.confirm(4200, 1500));
    }

    void testParseCIDRIsStrict() const
    {
        subnet_v4 s4;
        subnet_v6 s6;
        QCOMPARE(parseCIDR(u"192.0.2.0/24"_s, s4, s6), 1);
        QCOMPARE(s4.prefix, 24);
        QCOMPARE(parseCIDR(u"2001:db8::/32"_s, s4, s6), 2);
        QCOMPARE(parseCIDR(u"192.0.2.1"_s, s4, s6), 1);
        QCOMPARE(s4.prefix, 32);
        // Malformed prefixes reject the line instead of degrading to a
        // host ban, and absurdly broad prefixes are refused.
        QCOMPARE(parseCIDR(u"192.0.2.0/abc"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"192.0.2.0/33"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"192.0.2.0/"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"0.0.0.0/0"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"10.0.0.0/7"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"::/0"_s, s4, s6), 0);
        QCOMPARE(parseCIDR(u"2001:db8::/15"_s, s4, s6), 0);
        // IPv4-mapped IPv6 rules normalize to the v4 rule they denote.
        QCOMPARE(parseCIDR(u"::ffff:192.0.2.0/24"_s, s4, s6), 1);
        QCOMPARE(s4.prefix, 24);
        QCOMPARE(parseCIDR(u"::ffff:192.0.2.0/120"_s, s4, s6), 1);
        QCOMPARE(s4.prefix, 24);
    }

    void testShadowbanIdentityNormalization() const
    {
        std::unique_ptr<shadowban_list> list(
            make_shadowban_list({u"::ffff:192.0.2.1"_s, u"2001:0db8:0000::1"_s, u"not-an-ip"_s}));
        const auto v4 = AntiLeechDetail::classify_peer(lt::make_address("192.0.2.1"));
        const auto v4Mapped = AntiLeechDetail::classify_peer(lt::make_address("::ffff:192.0.2.1"));
        const auto v6 = AntiLeechDetail::classify_peer(lt::make_address("2001:db8::1"));
        const auto other = AntiLeechDetail::classify_peer(lt::make_address("192.0.2.2"));
        QVERIFY(shadowban_contains(*list, v4));
        QVERIFY(shadowban_contains(*list, v4Mapped));
        QVERIFY(shadowban_contains(*list, v6));
        QVERIFY(!shadowban_contains(*list, other));

        // Canonical text form: mapped folds to IPv4, inet_aton shorthand
        // and garbage are rejected.
        QCOMPARE(canonical_shadowban_ip(u"::ffff:192.0.2.1"_s), u"192.0.2.1"_s);
        QCOMPARE(canonical_shadowban_ip(u"2001:0db8:0000::1"_s), u"2001:db8::1"_s);
        QVERIFY(canonical_shadowban_ip(u"192.0.2"_s).isEmpty());
        QVERIFY(canonical_shadowban_ip(u"not-an-ip"_s).isEmpty());
        QCOMPARE(canonical_shadowban_ip(u"255.255.255.255"_s), u"255.255.255.255"_s);

        // Every non-strict form is rejected, including signed/whitespace
        // octets and shorthand hiding in a mapped IPv6 tail - and, the
        // actual hazard, none of them reach the ban set denoting some
        // other address.
        const QStringList rejected = {u"192.0.2"_s, u"1.2.3"_s, u"010.0.0.1"_s
            , u"256.1.1.1"_s, u"-1.2.3.4"_s, u"+1.2.3.4"_s, u" 1.2.3.4"_s
            , u"::ffff:192.0.2"_s, u"::192.0.2"_s, u"::ffff:-1.2.3.4"_s};
        for (const QString &ip : rejected)
            QVERIFY2(canonical_shadowban_ip(ip).isEmpty(), qPrintable(ip));
        std::unique_ptr<shadowban_list> rejectedList(make_shadowban_list(rejected));
        QVERIFY(rejectedList->v4.empty());
        QVERIFY(rejectedList->v6.empty());

        // The peer-list matcher shares the gate's parser: a legacy
        // shorthand entry matches nobody, mapped forms match their IPv4.
        const auto shorthandPeer = AntiLeechDetail::classify_peer(lt::make_address("192.0.0.2"));
        QVERIFY(!AntiLeechDetail::shadowban_entries_match(shorthandPeer, {u"192.0.2"_s}));
        QVERIFY(AntiLeechDetail::shadowban_entries_match(shorthandPeer, {u"192.0.0.2"_s}));
        QVERIFY(AntiLeechDetail::shadowban_entries_match(v4Mapped, {u"192.0.2.1"_s}));
        QVERIFY(AntiLeechDetail::shadowban_entries_match(v6, {u"2001:0db8::1"_s}));
        QVERIFY(!AntiLeechDetail::shadowban_entries_match(v6, {u"::ffff:192.0.2"_s}));
    }

    void testPublishedSnapshotReclamation() const
    {
        SnapshotTracked::destroyed = 0;
        AntiLeechDetail::published_snapshot<SnapshotTracked> snapshot(new SnapshotTracked());
        {
            auto guard = snapshot.read();
            QVERIFY(guard.get() != nullptr);
            snapshot.publish(new SnapshotTracked());
            // The guarded snapshot survives the publish...
            QCOMPARE(SnapshotTracked::destroyed, 0);
            QVERIFY(guard.get() != snapshot.current());
        }
        // ...and is reclaimed by the next publish once unguarded, instead of
        // accumulating until shutdown.
        snapshot.publish(new SnapshotTracked());
        QCOMPARE(SnapshotTracked::destroyed, 2); // both replaced snapshots reclaimed
        QCOMPARE(snapshot.generation(), std::uint64_t {2});
    }

    void testBanEntryTtl() const
    {
        std::unordered_map<std::uint32_t, std::int64_t> bans;
        const std::int64_t now = nowEpochSec();
        QVERIFY(addBanEntry(bans, 0xC0000201u, now + kBanTtlSec, now));
        QVERIFY(banEntryActive(bans, 0xC0000201u, now));
        QVERIFY(!banEntryActive(bans, 0xC0000201u, now + kBanTtlSec));
        // Re-banning an active entry extends it without counting as new;
        // re-banning after expiry counts as new again.
        QVERIFY(!addBanEntry(bans, 0xC0000201u, now + kBanTtlSec, now));
        bans[0xC0000201u] = now - 1;
        QVERIFY(addBanEntry(bans, 0xC0000201u, now + kBanTtlSec, now));
    }

    void testFastPcbAndIdlePredicates() const
    {
        QVERIFY(shouldFastPcbTest(false, 0.10, false));
        QVERIFY(!shouldFastPcbTest(false, 0.09, false));
        QVERIFY(!shouldFastPcbTest(true, 0.50, false));
        QVERIFY(!shouldFastPcbTest(false, 0.50, true));

        // Fast PCB must not raise the reported peak to computed progress:
        // a peer that reported 8% (computed 10%) and reconnects still
        // reporting 8% is not rewinding; resetting to 0 is.
        QVERIFY(!isProgressRewind(0.08f, 0.08f));
        QVERIFY(isProgressRewind(0.08f, 0.0f));
        QVERIFY(!isProgressRewind(-1.0f, 0.0f));

        QVERIFY(isIdleSample(0, 0, false));
        QVERIFY(isIdleSample(64, 64, false));
        QVERIFY(!isIdleSample(65, 0, false));
        QVERIFY(!isIdleSample(0, 0, true));
    }

    void testDedupSubscriptionMirrors() const
    {
        subscription_data sub;
        sub.v4 = {{0xC0000200u, 0xFFFFFF00u, 24}, {0xC0000200u, 0xFFFFFF00u, 24}
                  , {0xC0000200u, 0xFFFFFF80u, 25}};
        subnet_v6 v6 {};
        v6.net[0] = 0x20; v6.net[1] = 0x01; v6.prefix = 32;
        sub.v6 = {v6, v6};
        dedupSubscriptionMirrors(sub);
        QCOMPARE(sub.v4.size(), std::size_t {2});
        QCOMPARE(sub.v6.size(), std::size_t {1});
    }

    void testPeerFilterTrailingComment() const
    {
        QTemporaryFile file;
        QVERIFY(file.open());
        file.write("^-XL.* .* # xunlei\n^-BC.* .* extra\n");
        file.close();
        const peer_filter filter(file.fileName());
        QVERIFY(filter.match_peer(makePeer(u"1.2.3.4"_s, 6881, "Xunlei", "-XL0000-")));
        QVERIFY(!filter.match_peer(makePeer(u"1.2.3.4"_s, 6881, "BitComet", "-BC0000-")));
    }

    void testPeerInfoCountryWithoutManager() const
    {
        QVERIFY(Net::GeoIPManager::instance() == nullptr);

        const BitTorrent::PeerInfo peerInfo(makePeer(u"1.2.3.4"_s, 6881, "client", "-AA0000-"), QBitArray());
        QVERIFY(peerInfo.country().isEmpty());
        QVERIFY(peerInfo.country().isEmpty()); // a second (cached) query must not crash either
    }
};

QTEST_APPLESS_MAIN(TestPeerFilter)
#include "testpeerfilter.moc"
