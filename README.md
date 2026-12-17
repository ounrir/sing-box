## RULE-SET

| Source | Output | Description |
| --- | --- | --- |
| [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) | [geosite-cn.srs](https://raw.githubusercontent.com/ounrir/sing-box/refs/heads/main/geosite-cn.srs) | Domains and subdomains from `accelerated-domains.china.conf` |
| [NobyDa/geoip](https://github.com/NobyDa/geoip) | [geoip-cn.srs](https://raw.githubusercontent.com/ounrir/sing-box/refs/heads/main/geoip-cn.srs) | IPv4 and IPv6 ranges marked `CN` in `Private-GeoIP-CN.mmdb`, excluding `PRIVATE` entries |
| [AdGuardSDNSFilter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | [adguard.srs](https://raw.githubusercontent.com/ounrir/sing-box/refs/heads/main/adguard.srs) | DNS blocking rules with built-in exceptions |

**AdGuard matching logic**

`important OR (block AND NOT allow)`

The converter first removes rules disabled by `$badfilter`. In `adguard.srs`, exceptions (`@@`) override standard blocks. Blocks marked `$important` still match even when an exception applies.

Updated weekly.
