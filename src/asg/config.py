"""Settings for the gateway.

Spring twin: a @ConfigurationProperties(prefix = "asg") class plus a @Bean method
that builds it. get_settings() is the "bean". Endpoints ask for it with
Depends(get_settings), which is FastAPI's version of @Autowired.

M2: Settings now reads environment variables (and a .env file) that start with
ASG_, so ASG_DATABASE_URL=... overrides database_url. Same idea as Spring reading
asg.database-url from application.properties or the environment.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ASG_", env_file=".env", extra="ignore")

    env: str = "dev"
    # Like spring.datasource.url. "+asyncpg" picks the async Postgres driver.
    database_url: str = "postgresql+asyncpg://asg:asg@localhost:5432/asg"


@lru_cache  # build it once and reuse it, like a singleton @Bean
def get_settings() -> Settings:
    return Settings()
