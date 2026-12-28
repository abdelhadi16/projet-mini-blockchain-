# Merged benchmark summary

Fixed message: `6d342065636473612062656e63686d61726b206d657373616765` (26 bytes). Library: cryptography 50.0.2. Raw samples are in the JSON files under `results/`.

## Key and signature sizes (bytes)

| Scheme | Own private key | Own public key | Own signature | Library public key | Library signature |
|---|---:|---:|---:|---:|---:|
| ECDSA | 32 | 33 | 64 | 33 | 64 |
| EdDSA | 32 | 32 | 64 | 32 | 64 |

## Cryptography timings (ms, mean ± stdev)

| Scheme | Implementation | Keygen | Sign | Verify |
|---|---|---:|---:|---:|
| ECDSA | own | 46.0310 ± 5.1458 | 45.8013 ± 5.2149 | 93.2448 ± 6.9675 |
| ECDSA | library | 1.2353 ± 3.5851 | 2.2263 ± 3.1098 | 0.8398 ± 0.5734 |
| EdDSA | own | 98.4852 ± 29.3227 | 230.9787 ± 109.9662 | 189.6379 ± 52.0069 |
| EdDSA | library | 0.0620 ± 0.0048 | 0.0588 ± 0.0036 | 0.1684 ± 0.0217 |

Own/library mean-time ratios (own ÷ library):

| Scheme | Keygen | Sign | Verify |
|---|---:|---:|---:|
| ECDSA | 37.3× | 20.6× | 111.0× |
| EdDSA | 1589.6× | 3930.8× | 1126.0× |

## Block validation (B4)

| N | Mix | ECDSA txs | EdDSA txs | Reps | Mean ms | Stdev ms | Min ms | Max ms | Throughput tx/s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | ecdsa | 10 | 0 | 3 | 928.405 | 118.928 | 856.842 | 1065.690 | 10.88 |
| 10 | eddsa | 0 | 10 | 3 | 2326.566 | 176.284 | 2223.006 | 2530.110 | 4.31 |
| 10 | mixed | 5 | 5 | 3 | 1869.955 | 447.399 | 1420.807 | 2315.584 | 5.57 |
| 100 | ecdsa | 100 | 0 | 3 | 10042.598 | 271.333 | 9870.032 | 10355.348 | 9.96 |
| 100 | eddsa | 0 | 100 | 3 | 16617.351 | 58.011 | 16566.116 | 16680.338 | 6.02 |
| 100 | mixed | 50 | 50 | 3 | 12552.245 | 230.917 | 12402.210 | 12818.154 | 7.97 |
| 1000 | ecdsa | 1000 | 0 | 2 | 99396.156 | 1225.024 | 98529.934 | 100262.379 | 10.06 |
| 1000 | eddsa | 0 | 1000 | 2 | 206479.296 | 17614.947 | 194023.647 | 218934.945 | 4.86 |
| 1000 | mixed | 500 | 500 | 2 | 135969.775 | 2672.814 | 134079.811 | 137859.740 | 7.36 |

## Validation cost model fit: time(n) = intercept + slope·n

| Mix | Intercept ms | Slope ms/tx | R² | Predicted slope from own verify ms | Hashing overhead ms/tx |
|---|---:|---:|---:|---:|---:|
| ecdsa | 15.071 | 99.3891 | 1.00000 | 93.2448 | 6.1443 |
| eddsa | -1869.860 | 208.1377 | 0.99962 | 189.6379 | 18.4997 |
| mixed | -238.890 | 136.1339 | 0.99989 | 141.4414 | -5.3075 |

## Charts

- [Own ECDSA vs EdDSA timings (mean ms)](charts/crypto_timings_own.svg)
- [Own code vs reference library (mean ms, log scale)](charts/crypto_own_vs_library.svg)
- [Block validation time by block size and mix (mean ms, log scale)](charts/block_validation_time.svg)
- [Block validation throughput (transactions per second)](charts/block_throughput.svg)
