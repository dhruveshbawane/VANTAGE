# Sigma conversions

These queries were generated from [rules/sigma/](../../sigma/) with Sigma CLI 4.1.2, pySigma 2.4.0 and the Elasticsearch backend 2.2.1. They show portability; the rules running in Kibana were written separately.

| Rules | Output | Field mapping |
|---|---|---|
| Five Windows event rules | Lucene | `ecs_windows` |
| Failed-logon correlation | ES\|QL | `ecs_windows` |
| Linux SSH failure | Lucene | None |

To repeat a conversion from the repository root:

```bash
sigma convert -t lucene -p ecs_windows rules/sigma/windows_failed_logons.yml
sigma convert -t lucene --without-pipeline rules/sigma/linux_ssh_auth_failure.yml
sigma convert -t esql -p ecs_windows rules/sigma/windows_failed_logons.yml rules/sigma/mr_windows_failed_logon_burst.yml
```

A successful conversion does not prove that the fields match your data. The ES|QL correlation uses fixed five-minute buckets, so a burst that crosses a bucket boundary can be missed.
