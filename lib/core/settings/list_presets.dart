import 'package:flutter/foundation.dart';

/// A maintained public block list offered as a suggestion in the import
/// dialog.
///
/// Choosing one only fills in the address. Nothing is downloaded until the user
/// presses the import button, and the download is made by the app itself, not
/// through any server of ours. The app does not check that an address is still
/// served: if it is not, the import fails with the server's answer.
@immutable
class ListPreset {
  const ListPreset({
    required this.name,
    required this.description,
    required this.url,
  });

  final String name;
  final String description;
  final String url;
}

/// Suggestions for the ad block list. The built-in list only has a few dozen
/// domains, so on its own it blocks very little.
const List<ListPreset> adListPresets = [
  ListPreset(
    name: 'AdGuard DNS 필터',
    description: '광고·추적 도메인 목록 (AdGuard 관리)',
    url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
  ),
  ListPreset(
    name: 'HaGeZi Pro',
    description: '광고·추적·악성 도메인을 폭넓게 막는 목록 (HaGeZi 관리)',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt',
  ),
  ListPreset(
    name: 'HaGeZi Light',
    description: '오작동 위험을 줄인 가벼운 광고·추적 목록 (HaGeZi 관리)',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/light.txt',
  ),
  ListPreset(
    name: 'StevenBlack 통합 hosts',
    description: '광고·악성 도메인 hosts 목록 (StevenBlack 관리)',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
  ),
  ListPreset(
    name: 'Peter Lowe 광고 서버 목록',
    description: '약 3,500개의 광고·추적 서버 hosts 목록',
    url: 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext',
  ),
];

/// Suggestions for the tracker block list.
const List<ListPreset> trackerListPresets = [
  ListPreset(
    name: 'EasyPrivacy (Firebog)',
    description: '추적·분석 도메인 hosts 목록',
    url: 'https://v.firebog.net/hosts/Easyprivacy.txt',
  ),
  ListPreset(
    name: 'HaGeZi 삼성 기기 추적',
    description: '삼성 기기·앱의 텔레메트리 도메인 (HaGeZi 관리)',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.samsung.txt',
  ),
];
