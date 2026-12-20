# CRS 4.25.2 offline coverage

PL1 request cases passed: 2749/2813 (97.72%).
PL1 request cases failed: 0. Skipped: 64.
PL1 response cases passed: 72/77. Failed: 0.
Unclassified cases: 78. Total cases: 4987.
Files without YAML documents: 1. See empty-files.json.
The import uses the fixture setup, which inspects XML attribute values.
Rule matches are evaluated offline. No request is sent to any address.
Gate incomplete. No verified rule claims or differential results.

| Family | Phase | PL | Passed | Failed | Skipped |
| --- | --- | --- | --- | --- | --- |
| REQUEST-901-INITIALIZATION | 1 | None | 0 | 0 | 18 |
| REQUEST-911-METHOD-ENFORCEMENT | 1 | 1 | 8 | 0 | 0 |
| REQUEST-913-SCANNER-DETECTION | 1 | 1 | 9 | 0 | 0 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 1 | 1 | 196 | 0 | 34 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 1 | 2 | 15 | 0 | 0 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 1 | 3 | 20 | 0 | 0 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 1 | 4 | 13 | 0 | 1 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 2 | 1 | 62 | 0 | 15 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 2 | 2 | 14 | 0 | 43 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 2 | 3 | 4 | 0 | 1 |
| REQUEST-920-PROTOCOL-ENFORCEMENT | 2 | 4 | 10 | 0 | 0 |
| REQUEST-921-PROTOCOL-ATTACK | 1 | 1 | 28 | 0 | 1 |
| REQUEST-921-PROTOCOL-ATTACK | 1 | 2 | 21 | 0 | 0 |
| REQUEST-921-PROTOCOL-ATTACK | 1 | 3 | 1 | 0 | 0 |
| REQUEST-921-PROTOCOL-ATTACK | 2 | 1 | 56 | 0 | 0 |
| REQUEST-921-PROTOCOL-ATTACK | 2 | 3 | 3 | 0 | 6 |
| REQUEST-921-PROTOCOL-ATTACK | 2 | 4 | 1 | 0 | 0 |
| REQUEST-922-MULTIPART-ATTACK | 2 | 1 | 39 | 0 | 8 |
| REQUEST-930-APPLICATION-ATTACK-LFI | 1 | 1 | 34 | 0 | 0 |
| REQUEST-930-APPLICATION-ATTACK-LFI | 1 | 2 | 11 | 0 | 0 |
| REQUEST-930-APPLICATION-ATTACK-LFI | 2 | 1 | 35 | 0 | 0 |
| REQUEST-931-APPLICATION-ATTACK-RFI | 1 | 2 | 2 | 0 | 0 |
| REQUEST-931-APPLICATION-ATTACK-RFI | 2 | 1 | 16 | 0 | 0 |
| REQUEST-931-APPLICATION-ATTACK-RFI | 2 | 2 | 0 | 0 | 24 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 1 | 1 | 1 | 0 | 0 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 1 | 2 | 75 | 0 | 14 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 1 | 3 | 34 | 0 | 0 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 2 | 1 | 514 | 0 | 2 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 2 | 2 | 195 | 0 | 44 |
| REQUEST-932-APPLICATION-ATTACK-RCE | 2 | 3 | 37 | 0 | 31 |
| REQUEST-933-APPLICATION-ATTACK-PHP | 2 | 1 | 350 | 0 | 1 |
| REQUEST-933-APPLICATION-ATTACK-PHP | 2 | 2 | 27 | 0 | 0 |
| REQUEST-933-APPLICATION-ATTACK-PHP | 2 | 3 | 49 | 0 | 0 |
| REQUEST-933-APPLICATION-ATTACK-PHP | None | None | 0 | 0 | 11 |
| REQUEST-934-APPLICATION-ATTACK-GENERIC | 2 | 1 | 121 | 0 | 1 |
| REQUEST-934-APPLICATION-ATTACK-GENERIC | 2 | 2 | 118 | 0 | 1 |
| REQUEST-941-APPLICATION-ATTACK-XSS | 1 | 2 | 3 | 0 | 0 |
| REQUEST-941-APPLICATION-ATTACK-XSS | 2 | 1 | 239 | 0 | 0 |
| REQUEST-941-APPLICATION-ATTACK-XSS | 2 | 2 | 18 | 0 | 0 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 1 | 2 | 16 | 0 | 0 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 1 | 3 | 11 | 0 | 0 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 1 | 4 | 7 | 0 | 0 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 2 | 1 | 364 | 0 | 2 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 2 | 2 | 515 | 0 | 24 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 2 | 3 | 43 | 0 | 0 |
| REQUEST-942-APPLICATION-ATTACK-SQLI | 2 | 4 | 10 | 0 | 0 |
| REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION | 2 | 1 | 47 | 0 | 0 |
| REQUEST-944-APPLICATION-ATTACK-JAVA | 2 | 1 | 630 | 0 | 0 |
| REQUEST-944-APPLICATION-ATTACK-JAVA | 2 | 2 | 188 | 0 | 1 |
| REQUEST-944-APPLICATION-ATTACK-JAVA | 2 | 3 | 330 | 0 | 0 |
| REQUEST-944-APPLICATION-ATTACK-JAVA | 2 | 4 | 26 | 0 | 0 |
| REQUEST-944-APPLICATION-ATTACK-JAVA | None | None | 0 | 0 | 1 |
| REQUEST-949-BLOCKING-EVALUATION | 2 | None | 0 | 0 | 5 |
| REQUEST-999-COMMON-EXCEPTIONS-AFTER | None | None | 0 | 0 | 37 |
| RESPONSE-950-DATA-LEAKAGES | 4 | 1 | 9 | 0 | 0 |
| RESPONSE-951-DATA-LEAKAGES-SQL | 4 | 1 | 20 | 0 | 0 |
| RESPONSE-952-DATA-LEAKAGES-JAVA | 4 | 1 | 10 | 0 | 0 |
| RESPONSE-953-DATA-LEAKAGES-PHP | 4 | 1 | 7 | 0 | 5 |
| RESPONSE-953-DATA-LEAKAGES-PHP | 4 | 2 | 6 | 0 | 0 |
| RESPONSE-954-DATA-LEAKAGES-IIS | 4 | 1 | 5 | 0 | 0 |
| RESPONSE-954-DATA-LEAKAGES-IIS | 4 | 2 | 2 | 0 | 0 |
| RESPONSE-955-WEB-SHELLS | 4 | 1 | 10 | 0 | 0 |
| RESPONSE-956-DATA-LEAKAGES-RUBY | 4 | 1 | 11 | 0 | 0 |
| RESPONSE-956-DATA-LEAKAGES-RUBY | 4 | 2 | 3 | 0 | 1 |
| RESPONSE-959-BLOCKING-EVALUATION | 4 | None | 0 | 0 | 3 |
| RESPONSE-980-CORRELATION | None | None | 0 | 0 | 3 |

## PL1 cases that did not pass

| Reason | Cases |
| --- | --- |
| requires HTTP or other assertions | 32 |
| unsupported variable TX | 12 |
| unsupported log assertion | 9 |
| requires a backend other than the reflector | 5 |
| requires transport or encoded input | 4 |
| multipart body outside parser limits | 3 |
| macro in operand | 2 |
| unparseable JSON body | 1 |
| XML body outside parser limits | 1 |

## Differential against Coraza

Both engines evaluate the same messages offline with the same pinned rules.
A message counts as the same when both report the same set of translated rules.

Messages compared: 4649. Same: 4551. Accepted differences: 0. Different: 98. Not compared: 6.
Cases where both engines agree with each other on the rule under test: 4649.
Cases where Coraza meets the fixture expectation: 4655/4655.

| Side | Rule | Messages |
| --- | --- | --- |
| Coraza only | 920320 | 83 |
| Arkgate only | 942460 | 9 |
| Coraza only | 942100 | 3 |
| Arkgate only | 920273 | 1 |
| Arkgate only | 942370 | 1 |
| Arkgate only | 942420 | 1 |
| Arkgate only | 942421 | 1 |
| Arkgate only | 932200 | 1 |

Accepted differences:

