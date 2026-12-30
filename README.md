# Bloodrun

**Native Blood + C23 GitHub Actions runner & local CI engine in a single ~277 KiB binary.**

Zero .NET runtime. Zero Docker daemon required. Sub-10 ms cold start, native parallel DAG execution, content-addressed SHA-256 step caching, built-in native core actions (`checkout`, `cache`, `setup-node`, `setup-python`, artifacts), optional OS isolation, and a real multi-slot GitHub self-hosted runner agent.

*(Full cross-platform Linux + Windows benchmark tables & infographics updating with v0.1.0 release!)*
