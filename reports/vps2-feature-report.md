120 flows (56 proxy, 64 benign), 5 sessions, 383 numeric features.

| Feature | AUC | Proxy mean ± sd | Benign mean ± sd |
|---|---|---|---|
| `early_first10_size_down_std` | 0.9844 | 3616.4103 ± 266.9989 | 408.0456 ± 1078.2384 |
| `early_first10_size_up_q75` | 0.9821 | 692.0714 ± 381.0626 | 67.5938 ± 18.4947 |
| `early_first10_size_down_mean` | 0.9799 | 2360.2012 ± 478.0933 | 263.0445 ± 554.1165 |
| `early_first10_bytes_up` | 0.9795 | 3429.4821 ± 824.1369 | 1921.0 ± 156.9713 |
| `early_first20_up_down_byte_ratio` | 0.0206 | 0.3546 ± 0.0641 | 5.8951 ± 2.0986 |
| `early_first10_payload_up` | 0.9789 | 3095.3393 ± 781.3729 | 1638.0 ± 160.5514 |
| `early_first10_size_down_q75` | 0.9788 | 2714.0223 ± 1705.9077 | 80.5586 ± 57.3111 |
| `early_first10_size_down_q90` | 0.9788 | 5987.4 ± 710.8282 | 678.1984 ± 1649.5244 |
| `early_first10_size_up_q50` | 0.9782 | 104.9554 ± 51.3169 | 54.0625 ± 3.1867 |
| `early_first10_size_all_q50` | 0.9777 | 76.5714 ± 13.7482 | 53.8828 ± 2.9206 |
| `early_first10_size_all_q75` | 0.9777 | 785.0938 ± 423.3853 | 77.6641 ± 47.4631 |
| `early_first10_size_all_mean` | 0.9757 | 1181.7982 ± 72.1795 | 322.3156 ± 292.9882 |
| `early_first10_size_up_mean` | 0.9750 | 540.6013 ± 69.8514 | 369.2969 ± 42.4704 |
| `early_first10_size_up_q90` | 0.9750 | 1420.1661 ± 150.7401 | 999.6281 ± 123.2994 |
| `early_first3000ms_duration_ms` | 0.9715 | 1331.7597 ± 278.6384 | 249.9015 ± 347.3811 |
| `early_first10_bursts_mean_bytes` | 0.9690 | 2206.9814 ± 334.9959 | 532.3857 ± 493.0617 |
| `early_first20_packets_down` | 0.9628 | 10.5357 ± 0.8937 | 5.7031 ± 1.6299 |
| `early_first20_size_down_n` | 0.9628 | 10.5357 ± 0.8937 | 5.7031 ± 1.6299 |
| `duration_ms` | 0.9559 | 1331.7597 ± 278.6384 | 329.3463 ± 699.8256 |
| `early_first50_bursts_mean_bytes` | 0.9506 | 7618.5478 ± 10317.9038 | 736.074 ± 1531.4732 |
