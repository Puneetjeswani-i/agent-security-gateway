"""Settings for the gateway (M1).

Spring twin: a @ConfigurationProperties class plus a @Bean method that builds it.
get_settings() is the "bean". Endpoints ask for it with Depends(get_settings),
which is FastAPI's version of @Autowired.
"""

from functools import lru_cache

from pydantic import BaseModel


class Settings(BaseModel):
    env: str = "dev"  # later: read from environment variables / .env


@lru_cache  # build it once and reuse it, like a singleton @Bean
def get_settings() -> Settings:
    return Settings()
