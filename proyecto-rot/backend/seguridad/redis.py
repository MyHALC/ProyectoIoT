from functools import lru_cache
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from config import config


@lru_cache(maxsize=1)
def obtener_redis():
    return Redis.from_url(config.redis_url, decode_responses=True, socket_connect_timeout=2,
                          socket_timeout=2, retry=Retry(NoBackoff(), 0))
