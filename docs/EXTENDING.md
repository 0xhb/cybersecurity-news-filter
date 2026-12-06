# Extending Fetchers & AI Providers

The codebase is intentionally modular so you can add new news sources or AI providers without modifying the core pipeline.

---

## Adding a New News Source Fetcher

1. Create a new file in `src/fetchers/` (for example, `src/fetchers/reddit.py`) and subclass `BaseFetcher`:

```python
import httpx
from src.fetchers.base import BaseFetcher
from src.models import NewsItem
from src.pipeline.dedup import clean_text, compute_content_hash, extract_cve_ids


class RedditNetsecFetcher(BaseFetcher):
    @property
    def name(self) -> str:
        return "Reddit_netsec"

    async def fetch(self, client: httpx.AsyncClient) -> list[NewsItem]:
        resp = await client.get(
            "https://www.reddit.com/r/netsec/new.json?limit=20",
            headers={"User-Agent": "CybersecurityNewsFilter/1.0"},
        )
        resp.raise_for_status()
        # Normalize each post into a NewsItem and return the list
        ...
```

2. Add a small Pydantic config model in `src/config.py` under `SourcesConfig` (with `enabled: bool = False`).
3. Register the fetcher in `build_fetchers()` inside `src/pipeline/runner.py`.
4. Add a unit test in `tests/test_dedup_and_fetchers.py` using `httpx.MockTransport`.

---

## Adding a New AI Provider

1. Create a new file in `src/ai/` and subclass `BaseAIProvider`:

```python
import httpx
from src.ai.base import BaseAIProvider


class MyCustomProvider(BaseAIProvider):
    @property
    def provider_name(self) -> str:
        return "my_provider"

    async def _complete(
        self,
        system_prompt: str,
        user_content: str,
        client: httpx.AsyncClient,
    ) -> str:
        # Call your provider's REST API and return the raw JSON text string.
        # Retries, exponential backoff, batching, and JSON validation are inherited!
        ...
```

2. Add `"my_provider"` to `AIConfig.provider` in `src/config.py` and wire its API key in `SecretsConfig` + `get_active_ai_api_key()`.
3. Register it in `create_ai_provider()` in `src/ai/factory.py`.

> **Tip:** If your new AI provider supports the OpenAI `/v1/chat/completions` API format (e.g., Groq, Mistral, Together, OpenRouter, Ollama, LM Studio), you don't need to write any code—just set `ai.provider: openai_compatible` and `ai.base_url` in `config.yaml`!
