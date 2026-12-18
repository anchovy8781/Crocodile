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
    name: 'StevenBlack 통합 hosts',
    description: '광고·악성 도메인 hosts 목록 (StevenBlack 관리)',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
  ),
];
