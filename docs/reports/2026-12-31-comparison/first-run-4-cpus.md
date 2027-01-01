# Comparison benchmark

Median of the rounds, with the lowest and the highest round in brackets.

- rules that Arkgate imported: {'rules': 206, 'entries': {'control': 229, 'skipped: a rule that is not translated': 42, 'skipped: non-rule directive': 38, 'skipped: outside explicit PL1': 195, 'skipped: unsupported variable TX': 7, 'translated': 206}}
- machine: 4 CPUs, x86_64, Linux 7.0.0-38-generic
- cpu: AMD Ryzen 7 3800X 8-Core Processor
- memory_mib: 7936
- arkgate: arkgate 0.1.0-dev
- nginx: nginx version: nginx/1.22.1
- krakend: KrakenD Version: 3.0.8
- rounds: 3

## No rules

### 1000 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 0.690 (0.627 to 0.992) | 3.031 (2.208 to 35.833) | 0 | n/a | n/a |
| arkgate | 0.902 (0.794 to 0.921) | 4.921 (3.159 to 5.930) | 0 | 0.2960 (0.2030 to 0.3080) | 30.4 (29.5 to 30.7) |
| nginx | 0.826 (0.732 to 1.070) | 4.803 (3.299 to 6.293) | 0 | 0.1430 (0.0870 to 0.2420) | 44.8 (44.5 to 44.8) |
| nginx-no-log | 0.939 (0.880 to 1.178) | 5.114 (5.107 to 8.130) | 0 | 0.1740 (0.1530 to 0.2750) | 45.2 (44.5 to 45.4) |
| pingora | 1.181 (0.848 to 1.186) | 7.093 (3.963 to 9.625) | 0 | 0.4070 (0.2040 to 0.4080) | 10.9 (9.8 to 11.1) |
| krakend | 1.226 (0.968 to 1.346) | 9.599 (8.293 to 10.788) | 0 | 0.6690 (0.4520 to 0.7780) | 67.4 (62.6 to 70.5) |
| go-proxy | 1.140 (0.745 to 1.215) | 9.050 (2.559 to 10.012) | 0 | 0.5600 (0.2220 to 0.6400) | 21.2 (20.0 to 21.7) |

### 5000 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| direct | 0.669 (0.633 to 1.233) | 21.903 (9.173 to 63.780) | 0 | n/a | n/a |
| arkgate | 0.337 (0.335 to 0.344) | 9.168 (1.580 to 34.460) | 0 | 0.1650 (0.1650 to 0.1680) | 53.2 (37.2 to 56.3) |
| nginx | 0.787 (0.483 to 0.992) | 67.722 (16.455 to 147.073) | 0 | 0.1010 (0.0580 to 0.1260) | 49.9 (45.8 to 50.2) |
| nginx-no-log | 0.572 (0.534 to 0.766) | 131.762 (111.515 to 164.545) | 0 | 0.1100 (0.0840 to 0.1150) | 50.3 (48.6 to 51.3) |
| pingora | 0.299 (0.288 to 0.338) | 58.131 (50.519 to 72.834) | 0 | 0.1210 (0.1170 to 0.1290) | 44.0 (37.8 to 45.3) |
| krakend | 0.390 (0.380 to 0.403) | 108.241 (2.567 to 190.852) | 0 | 0.2300 (0.2260 to 0.2400) | 100.8 (66.3 to 132.3) |
| go-proxy | 0.358 (0.339 to 0.374) | 121.308 (2.391 to 133.093) | 0 | 0.2020 (0.1950 to 0.2120) | 79.6 (21.7 to 91.1) |

### Highest rate that held

Every request answered with 200 and p99 at most 50 ms, on the ladder 2000, 4000, 8000, 12000, 16000, 24000, 32000.

| Program | Requests per second |
| --- | ---: |
| direct | 4000 (4000 to 16000) |
| arkgate | 8000 (8000 to 8000) |
| nginx | 2000 (2000 to 16000) |
| nginx-no-log | 8000 (2000 to 12000) |
| pingora | 2000 (2000 to 2000) |
| krakend | 2000 (0 to 8000) |
| go-proxy | 2000 (2000 to 8000) |

## Core Rule Set, paranoia level 1

### 50 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| arkgate-crs | 2.644 (2.351 to 2.704) | 12.845 (12.397 to 13.731) | 0 | 2.1600 (1.9600 to 2.2400) | 122.4 (122.3 to 122.6) |
| coraza-crs | 6.068 (4.937 to 7.853) | 508.424 (494.753 to 629.024) | 0 | 44.3700 (41.2900 to 50.6800) | 581.1 (568.1 to 634.2) |
| arkgate-crs-repeated | 2.003 (1.906 to 2.543) | 6.519 (5.646 to 7.536) | 0 | 1.3900 (1.2600 to 1.7400) | 116.7 (116.6 to 116.8) |

### 500 requests per second

| Program | p50 ms | p99 ms | Not answered | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| arkgate-crs | 2.184 (1.345 to 2.496) | 18.226 (10.630 to 25.812) | 0 | 1.9150 (1.0640 to 2.1600) | 133.6 (132.3 to 136.0) |
| coraza-crs | 1016.866 (922.375 to 1193.774) | 1965.573 (1929.527 to 1971.547) | 27781 | 117.7550 (97.5360 to 120.5120) | 4897.2 (4391.4 to 5122.4) |
| arkgate-crs-repeated | 1.734 (1.372 to 1.919) | 8.873 (5.521 to 10.373) | 0 | 1.1880 (0.8020 to 1.2960) | 122.1 (121.8 to 122.2) |

### Highest rate that held

Every request answered with 200 and p99 at most 50 ms, on the ladder 25, 50, 100, 200, 500, 1000, 2000, 3000, 4000, 6000, 8000.

| Program | Requests per second |
| --- | ---: |
| arkgate-crs | 3000 (1000 to 3000) |
| coraza-crs | 0 (0 to 0) |
| arkgate-crs-repeated | 2000 (1000 to 4000) |

### Highest rate that held, light mix

The same rule, with the kinds get,post-1k only, on the ladder 100, 200, 500, 1000, 2000, 4000, 8000, 12000, 16000.

| Program | Requests per second |
| --- | ---: |
| arkgate-crs | 4000 (1000 to 4000) |
| coraza-crs | 0 (0 to 0) |
| arkgate-crs-repeated | 4000 (1000 to 4000) |

### What one request costs, by kind, at 20 requests per second

The client waits up to 30 seconds here, so a slow answer is still an answer.

| Program | Kind | Sent | Answered | Statuses | p50 ms | p99 ms |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| arkgate-crs | attack-sqli | 24 | 24 | 403: 24 | 1.97 (1.81 to 2.35) | 2.66 (2.59 to 3.15) |
| arkgate-crs | attack-xss | 33 | 33 | 403: 33 | 2.20 (2.15 to 2.37) | 2.65 (2.59 to 6.27) |
| arkgate-crs | get | 798 | 798 | 200: 798 | 2.20 (2.19 to 2.70) | 6.60 (6.13 to 10.03) |
| arkgate-crs | post-16k | 90 | 90 | 200: 90 | 5.61 (5.47 to 6.12) | 9.58 (7.83 to 10.73) |
| arkgate-crs | post-1k | 231 | 231 | 200: 231 | 2.75 (2.43 to 2.87) | 5.64 (5.24 to 9.88) |
| arkgate-crs | post-60k | 24 | 24 | 200: 24 | 13.03 (12.64 to 13.28) | 15.15 (13.71 to 17.86) |
| coraza-crs | attack-sqli | 24 | 24 | 403: 24 | 3.33 (2.94 to 6.02) | 5.45 (3.55 to 8.67) |
| coraza-crs | attack-xss | 33 | 33 | 403: 33 | 4.67 (3.70 to 5.21) | 9.12 (6.85 to 10.70) |
| coraza-crs | get | 798 | 798 | 200: 798 | 5.34 (3.84 to 5.44) | 14.29 (12.94 to 22.39) |
| coraza-crs | post-16k | 90 | 90 | 200: 90 | 297.19 (269.28 to 310.02) | 382.05 (329.73 to 393.91) |
| coraza-crs | post-1k | 231 | 231 | 200: 231 | 25.67 (21.46 to 26.96) | 49.08 (38.86 to 56.33) |
| coraza-crs | post-60k | 24 | 24 | 200: 24 | 435.83 (401.61 to 494.68) | 489.88 (436.60 to 548.43) |
| arkgate-crs-repeated | attack-sqli | 24 | 24 | 403: 24 | 2.02 (1.75 to 2.10) | 2.32 (2.03 to 3.67) |
| arkgate-crs-repeated | attack-xss | 33 | 33 | 403: 33 | 2.36 (2.03 to 2.45) | 2.87 (2.87 to 3.24) |
| arkgate-crs-repeated | get | 798 | 798 | 200: 798 | 2.45 (1.75 to 2.58) | 5.66 (5.43 to 5.89) |
| arkgate-crs-repeated | post-16k | 90 | 90 | 200: 90 | 3.25 (2.52 to 3.54) | 5.21 (4.89 to 5.94) |
| arkgate-crs-repeated | post-1k | 231 | 231 | 200: 231 | 2.48 (1.75 to 2.73) | 5.95 (3.90 to 6.09) |
| arkgate-crs-repeated | post-60k | 24 | 24 | 200: 24 | 5.22 (3.97 to 5.26) | 5.92 (4.73 to 6.17) |

| Program | CPU ms per request of this mix |
| --- | ---: |
| arkgate-crs | 2.375 (2.175 to 2.400) |
| coraza-crs | 43.575 (37.175 to 45.975) |
| arkgate-crs-repeated | 1.825 (1.350 to 1.950) |

### Attack requests of the load

| Program | Kind | Answers by status, all rounds | Reached the upstream |
| --- | --- | --- | ---: |
| arkgate-crs | attack-sqli | 403: 627 | 0 |
| arkgate-crs | attack-xss | 403: 945 | 0 |
| coraza-crs | attack-sqli | 403: 155, 0: 472 | 0 |
| coraza-crs | attack-xss | 403: 245, 0: 700 | 0 |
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
| arkgate-crs-repeated | sqli | blocked | 4 | 0 |
| arkgate-crs-repeated | xss | blocked | 4 | 0 |
| arkgate-crs-repeated | other-attacks | blocked | 5 | 0 |
| arkgate-crs-repeated | harmless | passed | 6 | 0 |

## Left out

- modsecurity-crs: failed in round 3: [Errno 17] File exists: '/bench/src/compare-work/nginx-47117'
