## RULE-SET

| Source | Output | Description |
| --- | --- | --- |
| [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) | [china.srs](https://raw.githubusercontent.com/ounrir/sing-box/refs/heads/main/china.srs) | Domains and subdomains from `accelerated-domains.china.conf` |
| [AdGuardSDNSFilter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | [adguard.srs](https://raw.githubusercontent.com/ounrir/sing-box/refs/heads/main/adguard.srs) | DNS blocking rules with built-in exceptions |

**AdGuard matching logic**

`important OR (block AND NOT allow)`

The converter first removes rules disabled by `$badfilter`. In `adguard.srs`, exceptions (`@@`) override standard blocks. Blocks marked `$important` still match even when an exception applies.

Updated weekly.
