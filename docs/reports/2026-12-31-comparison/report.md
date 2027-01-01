# Comparison benchmark

Median of the rounds, with the lowest and the highest round in brackets.

- rules that Arkgate imported: {'rules': 206, 'entries': {'control': 229, 'skipped: a rule that is not translated': 42, 'skipped: non-rule directive': 38, 'skipped: outside explicit PL1': 195, 'skipped: unsupported variable TX': 7, 'translated': 206}}
- machine: 8 CPUs, x86_64, Linux 7.0.0-38-generic
- use of the CPUs: the program [0, 1, 2, 3], the upstream [4, 5], the load generator [6, 7]
- cpu: Intel(R) Xeon(R) E-2386G CPU @ 3.50GHz
- memory_mib: 32090
- arkgate: arkgate 0.1.0-dev
- nginx: nginx version: nginx/1.22.1
- krakend: KrakenD Version: 3.0.8
- rounds: 3

## No rules

### 1000 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 0.753 (0.637 to 0.907) | 5.356 (2.353 to 9.972) | 0 | n/a | n/a |
| arkgate | 1.037 (0.892 to 1.102) | 4.731 (3.522 to 7.831) | 0 | 0.4100 (0.2750 to 0.4110) | 31.8 (31.5 to 34.0) |
| nginx | 1.117 (1.106 to 1.187) | 6.743 (6.532 to 8.646) | 0 | 0.2540 (0.2270 to 0.2680) | 45.1 (44.7 to 45.3) |
| nginx-no-log | 0.993 (0.936 to 1.140) | 5.106 (4.885 to 6.646) | 0 | 0.1530 (0.1410 to 0.2550) | 45.9 (45.9 to 46.2) |
| pingora | 1.247 (1.000 to 1.249) | 7.090 (4.292 to 7.689) | 0 | 0.4120 (0.2450 to 0.4490) | 10.2 (9.8 to 10.3) |
| krakend | 1.391 (1.303 to 1.590) | 7.426 (6.919 to 12.518) | 0 | 0.6920 (0.6600 to 0.9190) | 64.4 (61.8 to 64.4) |
| go-proxy | 1.388 (1.372 to 1.459) | 9.580 (8.164 to 10.059) | 0 | 0.7160 (0.7010 to 0.7770) | 21.2 (21.1 to 22.5) |

### 5000 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 0.670 (0.659 to 0.676) | 24.391 (4.273 to 49.651) | 0 | n/a | n/a |
| arkgate | 0.430 (0.385 to 0.889) | 3.620 (3.345 to 678.783) | 0 | 0.1960 (0.1840 to 0.3330) | 35.2 (34.5 to 187.8) |
| nginx | 0.512 (0.443 to 0.520) | 9.173 (4.133 to 11.204) | 0 | 0.1280 (0.1120 to 0.1390) | 45.8 (44.9 to 46.7) |
| nginx-no-log | 0.512 (0.491 to 0.571) | 5.846 (5.106 to 30.437) | 0 | 0.1060 (0.0850 to 0.1260) | 46.3 (46.0 to 47.5) |
| pingora | 0.551 (0.530 to 0.558) | 5.991 (5.291 to 7.462) | 0 | 0.1860 (0.1770 to 0.1980) | 16.1 (15.2 to 18.6) |
| krakend | 0.789 (0.704 to 1.032) | 57.305 (8.721 to 64.347) | 0 | 0.3370 (0.3300 to 0.3790) | 90.2 (68.3 to 94.6) |
| go-proxy | 0.894 (0.755 to 1.063) | 28.684 (18.260 to 50.084) | 0 | 0.3260 (0.3030 to 0.3580) | 50.6 (39.8 to 60.1) |

### 10000 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 0.291 (0.280 to 0.405) | 27.294 (11.640 to 125.975) | 0 | n/a | n/a |
| arkgate | 0.496 (0.395 to 1.638) | 64.066 (8.040 to 159.692) | 0 | 0.2100 (0.1770 to 0.2430) | 113.2 (51.1 to 251.3) |
| nginx | 0.391 (0.388 to 1.049) | 141.705 (75.547 to 227.291) | 0 | 0.0920 (0.0890 to 0.1240) | 53.8 (51.5 to 57.9) |
| nginx-no-log | 0.372 (0.221 to 0.395) | 116.940 (4.490 to 199.558) | 0 | 0.0810 (0.0560 to 0.0840) | 49.4 (46.3 to 54.7) |
| pingora | 0.788 (0.480 to 1.569) | 290.796 (205.373 to 569.330) | 0 | 0.1870 (0.1670 to 0.1980) | 205.9 (135.5 to 236.0) |
| krakend | 2.927 (0.485 to 4.256) | 891.854 (104.179 to 1373.908) | 0 | 0.2690 (0.2200 to 0.2780) | 564.6 (146.3 to 586.1) |
| go-proxy | 0.848 (0.481 to 2.749) | 158.712 (55.105 to 410.161) | 0 | 0.2120 (0.2000 to 0.2460) | 128.9 (58.2 to 204.4) |

### Highest rate that held

A step of 10 seconds holds when every request is answered with 200 and p99 is at most 50 ms. Zero means that the first step did not hold.

- Whole mix: the steps 2000, 4000, 8000, 12000, 16000, 24000, 32000

| Program | Whole mix |
| --- | ---: |
| direct | 8000 (4000 to 16000) |
| arkgate | 4000 (4000 to 12000) |
| nginx | 8000 (4000 to 8000) |
| nginx-no-log | 8000 (2000 to 16000) |
| pingora | 8000 (4000 to 12000) |
| krakend | 4000 (2000 to 4000) |
| go-proxy | 4000 (4000 to 8000) |

The step that did not hold, for each round: its rate, its p99 and the requests without an answer.

| Program | Whole mix |
| --- | --- |
| direct | 24000: 4257 ms, 182806, 12000: 395 ms, 0, 8000: 307 ms, 0 |
| arkgate | 8000: 160 ms, 0, 8000: 252 ms, 0, 16000: 2883 ms, 13651 |
| nginx | 8000: 259 ms, 0, 12000: 3649 ms, 26265, 12000: 4970 ms, 45971 |
| nginx-no-log | 12000: 131 ms, 0, 4000: 179 ms, 0, 24000: 4870 ms, 194871 |
| pingora | 8000: 638 ms, 0, 12000: 4890 ms, 69000, 16000: 5344 ms, 115153 |
| krakend | 8000: 132 ms, 0, 8000: 101 ms, 0, 4000: 141 ms, 0 |
| go-proxy | 8000: 253 ms, 0, 12000: 176 ms, 0, 8000: 507 ms, 0 |

## Core Rule Set, paranoia level 1

### 50 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| arkgate-crs | 2.686 (2.635 to 2.689) | 17.281 (15.059 to 20.586) | 0 | 2.4100 (2.0400 to 2.4300) | 122.6 (122.6 to 123.3) |
| coraza-crs | 5.947 (4.860 to 12.538) | 635.020 (493.307 to 839.226) | 0 | 45.1100 (41.4200 to 54.4600) | 670.3 (652.6 to 852.5) |
| modsecurity-crs | 0.000 (0.000 to 7.542) | 0.000 (0.000 to 1102.697) | 2000 | 51.0600 (51.0600 to 51.0600) | 207.1 (206.0 to 207.5) |
| arkgate-crs-repeated | 2.431 (1.601 to 2.677) | 8.068 (4.619 to 8.201) | 0 | 1.5000 (0.9500 to 1.8400) | 116.2 (116.2 to 116.5) |

### 500 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| arkgate-crs | 2.501 (2.154 to 2.706) | 32.718 (18.995 to 34.167) | 0 | 2.5310 (1.9370 to 2.5400) | 134.8 (134.4 to 135.3) |
| coraza-crs | 915.968 (782.020 to 1217.806) | 1955.172 (1940.647 to 1990.566) | 27936 | 120.0280 (114.4390 to 140.9880) | 4453.4 (4030.2 to 4461.4) |
| modsecurity-crs | 0.000 (0.000 to 340.889) | 0.000 (0.000 to 1407.384) | 29688 | 283.7180 (283.7180 to 283.7180) | 207.5 (206.7 to 211.4) |
| arkgate-crs-repeated | 2.072 (1.342 to 2.293) | 9.709 (3.896 to 11.751) | 0 | 1.3990 (0.7140 to 1.6870) | 121.7 (121.5 to 121.8) |

### Highest rate that held

A step of 10 seconds holds when every request is answered with 200 and p99 is at most 50 ms. Zero means that the first step did not hold.

- Whole mix: the steps 25, 50, 100, 200, 500, 1000, 2000, 3000, 4000, 6000, 8000
- Kinds get,post-1k: the steps 100, 200, 500, 1000, 2000, 4000, 8000, 12000, 16000
- Kind get: the steps 100, 200, 500, 1000, 2000, 4000, 8000, 12000, 16000

| Program | Whole mix | Kinds get,post-1k | Kind get |
| --- | ---: | ---: | ---: |
| arkgate-crs | 2000 (1000 to 2000) | 2000 (2000 to 4000) | 2000 (2000 to 4000) |
| coraza-crs | 0 (0 to 0) | 0 (0 to 100) | 500 (200 to 1000) |
| modsecurity-crs | 0 (0 to 0) | 0 (0 to 100) | 200 (200 to 200) |
| arkgate-crs-repeated | 3000 (3000 to 4000) | 2000 (500 to 4000) | 2000 (2000 to 4000) |

The step that did not hold, for each round: its rate, its p99 and the requests without an answer.

| Program | Whole mix | Kinds get,post-1k | Kind get |
| --- | --- | --- | --- |
| arkgate-crs | 2000: 84 ms, 0, 3000: 264 ms, 0, 3000: 54 ms, 0 | 4000: 112 ms, 0, 4000: 147 ms, 0, 8000: 265 ms, 0 | 4000: 94 ms, 0, 4000: 112 ms, 0, 8000: 144 ms, 0 |
| coraza-crs | 25: 642 ms, 0, 25: 647 ms, 0, 25: 412 ms, 0 | 100: 456 ms, 0, 100: 321 ms, 0, 200: 72 ms, 0 | 500: 57 ms, 0, 1000: 1170 ms, 0, 2000: 1821 ms, 10364 |
| modsecurity-crs | 25: 1679 ms, 3, 25: 1566 ms, 7, 25: 1454 ms, 0 | 100: 426 ms, 0, 100: 366 ms, 0, 200: 210 ms, 0 | 500: 145 ms, 0, 500: 885 ms, 132, 500: 1696 ms, 143 |
| arkgate-crs-repeated | 4000: 57 ms, 0, 4000: 72 ms, 0, 6000: 620 ms, 0 | 4000: 101 ms, 0, 8000: 419 ms, 0, 1000: 109 ms, 0 | 4000: 331 ms, 0, 8000: 1892 ms, 865, 4000: 58 ms, 0 |

### What one request costs, by kind, at 20 requests per second

The client waits up to 30 seconds here, so a slow answer is still an answer.

| Program | Kind | Sent | Answered | Statuses | p50 ms | p99 ms |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| arkgate-crs | attack-sqli | 24 | 24 | 403: 24 | 2.24 (2.13 to 2.43) | 3.24 (2.85 to 3.75) |
| arkgate-crs | attack-xss | 33 | 33 | 403: 33 | 2.05 (1.91 to 2.09) | 3.51 (3.33 to 4.33) |
| arkgate-crs | get | 798 | 798 | 200: 798 | 2.45 (2.41 to 2.47) | 7.12 (6.28 to 22.84) |
| arkgate-crs | post-16k | 90 | 90 | 200: 90 | 5.22 (5.16 to 5.47) | 9.10 (8.66 to 9.30) |
| arkgate-crs | post-1k | 231 | 231 | 200: 231 | 2.68 (2.61 to 2.85) | 5.31 (5.08 to 13.13) |
| arkgate-crs | post-60k | 24 | 24 | 200: 24 | 12.50 (12.35 to 12.90) | 17.81 (15.96 to 19.12) |
| coraza-crs | attack-sqli | 24 | 24 | 403: 24 | 3.63 (3.23 to 4.39) | 5.73 (5.24 to 8.12) |
| coraza-crs | attack-xss | 33 | 33 | 403: 33 | 4.16 (3.68 to 4.35) | 6.92 (6.30 to 9.53) |
| coraza-crs | get | 798 | 798 | 200: 798 | 4.86 (4.08 to 5.28) | 17.07 (16.28 to 20.73) |
| coraza-crs | post-16k | 90 | 90 | 200: 90 | 289.88 (282.17 to 300.99) | 471.25 (446.02 to 521.46) |
| coraza-crs | post-1k | 231 | 231 | 200: 231 | 26.84 (23.53 to 31.24) | 64.58 (62.68 to 98.92) |
| coraza-crs | post-60k | 24 | 24 | 200: 24 | 416.19 (413.91 to 507.72) | 507.83 (501.56 to 587.62) |
| modsecurity-crs | attack-sqli | 24 | 24 | 403: 24 | 6.11 (2.97 to 6.22) | 7.80 (3.53 to 9.72) |
| modsecurity-crs | attack-xss | 33 | 33 | 403: 33 | 7.17 (3.43 to 7.52) | 11.24 (3.89 to 14.66) |
| modsecurity-crs | get | 798 | 798 | 200: 798 | 8.90 (4.31 to 9.13) | 636.47 (7.44 to 688.78) |
| modsecurity-crs | post-16k | 90 | 90 | 200: 90 | 533.80 (221.74 to 560.21) | 799.50 (398.42 to 977.04) |
| modsecurity-crs | post-1k | 231 | 231 | 200: 231 | 39.69 (17.32 to 44.81) | 109.37 (37.39 to 616.33) |
| modsecurity-crs | post-60k | 24 | 24 | 200: 24 | 2003.45 (824.62 to 2078.83) | 2876.40 (966.92 to 3092.45) |
| arkgate-crs-repeated | attack-sqli | 24 | 24 | 403: 24 | 2.09 (1.43 to 2.11) | 3.10 (1.67 to 3.61) |
| arkgate-crs-repeated | attack-xss | 33 | 33 | 403: 33 | 2.18 (1.43 to 2.35) | 2.65 (2.06 to 2.67) |
| arkgate-crs-repeated | get | 798 | 798 | 200: 798 | 2.32 (1.52 to 2.61) | 6.53 (4.01 to 7.12) |
| arkgate-crs-repeated | post-16k | 90 | 90 | 200: 90 | 3.07 (2.06 to 3.48) | 6.42 (2.92 to 7.09) |
| arkgate-crs-repeated | post-1k | 231 | 231 | 200: 231 | 2.77 (1.64 to 3.00) | 6.63 (3.35 to 9.73) |
| arkgate-crs-repeated | post-60k | 24 | 24 | 200: 24 | 4.51 (3.29 to 5.43) | 5.14 (3.41 to 6.21) |

| Program | CPU ms per request of this mix |
| --- | ---: |
| arkgate-crs | 2.275 (2.075 to 2.400) |
| coraza-crs | 45.475 (45.000 to 48.625) |
| modsecurity-crs | 102.700 (42.300 to 105.950) |
| arkgate-crs-repeated | 1.800 (1.000 to 2.000) |

### Attack requests of the load

| Program | Kind | Answers by status, all rounds | Reached the upstream |
| --- | --- | --- | ---: |
| arkgate-crs | attack-sqli | 403: 627 | 0 |
| arkgate-crs | attack-xss | 403: 945 | 0 |
| coraza-crs | attack-sqli | 403: 169, 0: 458 | 0 |
| coraza-crs | attack-xss | 403: 255, 0: 690 | 0 |
| modsecurity-crs | attack-sqli | 0: 600, 403: 27 | 0 |
| modsecurity-crs | attack-xss | 0: 906, 403: 39 | 0 |
| arkgate-crs-repeated | attack-sqli | 403: 627 | 0 |
| arkgate-crs-repeated | attack-xss | 403: 945 | 0 |

### Cases of the test kit

| Program | Case | Expected | As expected | Other |
| --- | --- | --- | ---: | ---: |
| arkgate-crs | sqli | blocked | 4 | 0 |
| arkgate-crs | xss | blocked | 4 | 0 |
| arkgate-crs | other-attacks | blocked | 5 | 0 |
| arkgate-crs | harmless | passed | 6 | 0 |
| coraza-crs | sqli | blocked | 4 | 0 |
| coraza-crs | xss | blocked | 4 | 0 |
| coraza-crs | other-attacks | blocked | 5 | 0 |
| coraza-crs | harmless | passed | 6 | 0 |
| modsecurity-crs | sqli | blocked | 4 | 0 |
| modsecurity-crs | xss | blocked | 4 | 0 |
| modsecurity-crs | other-attacks | blocked | 5 | 0 |
| modsecurity-crs | harmless | passed | 6 | 0 |
| arkgate-crs-repeated | sqli | blocked | 4 | 0 |
| arkgate-crs-repeated | xss | blocked | 4 | 0 |
| arkgate-crs-repeated | other-attacks | blocked | 5 | 0 |
| arkgate-crs-repeated | harmless | passed | 6 | 0 |
