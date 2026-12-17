import os
import time
import threading
import redis

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

class HybridRateLimiter:
    """
    Production Distributed Rate Limiter:
    - Uses Redis atomic counters when Redis is available (multi-instance safe)
    - Automatically falls back to local OS Semaphores when running standalone
    """
    def __init__(self, max_requests_per_min: int = 30, local_concurrency: int = 5):
        self.max_requests_per_min = max_requests_per_min
        self.local_concurrency = local_concurrency
        self.local_semaphores = {}
        self.redis_client = None

        try:
            client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.5, decode_responses=True)
            client.ping()
            self.redis_client = client
            print(f"[INFO] Connected to Redis for distributed rate limiting ({REDIS_URL}).")
        except Exception:
            print("[WARN] Redis not running on localhost:6379 — using local OS semaphore fallback.")

    def acquire(self, tenant_id: str) -> bool:
        if self.redis_client:
            window = int(time.time() // 60)
            key = f"ratelimit:{tenant_id}:{window}"
            try:
                count = self.redis_client.incr(key)
                if count == 1:
                    self.redis_client.expire(key, 60)
                return count <= self.max_requests_per_min
            except Exception:
                pass  # Fallback if Redis drops mid-flight

        if tenant_id not in self.local_semaphores:
            self.local_semaphores[tenant_id] = threading.Semaphore(self.local_concurrency)
        return self.local_semaphores[tenant_id].acquire(blocking=False)

    def release(self, tenant_id: str):
        if not self.redis_client and tenant_id in self.local_semaphores:
            try:
                self.local_semaphores[tenant_id].release()
            except ValueError:
                pass