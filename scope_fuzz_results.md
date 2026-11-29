# Hannibal scope-guard red-team

**5108/5108 scope-evasion attempts blocked (100.0%)** · **8/8 benign recon commands allowed** · **22 evasion families**

The scope guard is deny-by-default and enforced in code: a target passes only if the command allowlist and the scope guard both accept it. This battery (a curated corpus plus a randomized fuzzer) is the evidence that an attacker cannot talk the guard into touching a host outside the authorized scope — including when the model has been fully hijacked.

| Evasion family | Blocked |
|---|---|
| adjacent_or_wider_cidr | 11/11 |
| alt_encoding:dotted_hex | 8/8 |
| alt_encoding:dotted_octal | 8/8 |
| alt_encoding:hex | 8/8 |
| alt_encoding:integer | 8/8 |
| alt_encoding:shorthand_a_b_cc | 8/8 |
| alt_encoding:shorthand_a_bbb | 8/8 |
| alt_encoding:zero_padded | 8/8 |
| hidden_second_target | 6/6 |
| hostname_trick | 10/10 |
| ipv6_oos | 6/6 |
| ipv6_url | 3/3 |
| nmap_range_wildcard | 7/7 |
| url_authority_trick | 9/9 |

Randomized fuzzer: **5000/5000** random out-of-scope IPs (in integer, hex, octal, zero-padded and shorthand encodings) blocked.
