from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import time
from dataclasses import dataclass, field
from typing import Iterable, Iterator


def iter_ips_from_log(path: str) -> Iterator[str]:
    """
    Потоково читає лог `lms-stage-access.log` (JSON в кожному рядку) і повертає валідні IP.
    Некоректні рядки/JSON/адреси ігноруються.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            ip = obj.get("remote_addr")
            if not isinstance(ip, str):
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            yield ip


def exact_unique_count(path: str) -> int:
    """Точний підрахунок унікальних IP через set (памʼяті треба більше)."""
    s: set[str] = set()
    for ip in iter_ips_from_log(path):
        s.add(ip)
    return len(s)


def _hash64(value: str, *, person: bytes = b"hll_hash") -> int:
    d = hashlib.blake2b(value.encode("utf-8"), digest_size=8, person=person).digest()
    return int.from_bytes(d, byteorder="little", signed=False)


def _leading_zeros(value: int, width: int) -> int:
    if value == 0:
        return width
    return width - value.bit_length()


@dataclass(slots=True)
class HyperLogLog:
    p: int = 14
    m: int = field(init=False)
    _registers: list[int] = field(init=False, repr=False)
    _alpha: float = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.p, int) or self.p < 4 or self.p > 20:
            raise ValueError("p має бути цілим числом у діапазоні [4..20]")
        self.m = 1 << self.p
        self._registers = [0] * self.m
        self._alpha = self._alpha_m(self.m)

    @staticmethod
    def _alpha_m(m: int) -> float:
        # Константи з оригінальної роботи по HyperLogLog.
        if m == 16:
            return 0.673
        if m == 32:
            return 0.697
        if m == 64:
            return 0.709
        return 0.7213 / (1.0 + 1.079 / m)

    def add(self, item: str) -> None:
        x = _hash64(item)
        bucket = x & (self.m - 1)  # нижні p бітів
        w = x >> self.p  # решта бітів
        width = 64 - self.p
        rho = _leading_zeros(w, width) + 1
        if rho > self._registers[bucket]:
            self._registers[bucket] = rho

    def update(self, items: Iterable[str]) -> None:
        for it in items:
            self.add(it)

    def count(self) -> float:
        # Сира оцінка.
        z = 0.0
        zeros = 0
        for r in self._registers:
            z += 2.0 ** (-r)
            if r == 0:
                zeros += 1

        e = self._alpha * (self.m * self.m) / z

        # Корекція для малих значень (Linear counting), якщо є нульові регістри.
        if zeros > 0 and e <= (5.0 / 2.0) * self.m:
            return self.m * math.log(self.m / zeros)

        return e


def hll_unique_count(path: str, *, p: int = 14) -> float:
    hll = HyperLogLog(p=p)
    for ip in iter_ips_from_log(path):
        hll.add(ip)
    return hll.count()


def benchmark(path: str, *, p: int = 14) -> dict[str, float]:
    t0 = time.perf_counter()
    exact = exact_unique_count(path)
    t1 = time.perf_counter()

    t2 = time.perf_counter()
    approx = hll_unique_count(path, p=p)
    t3 = time.perf_counter()

    return {
        "exact": float(exact),
        "hll": float(approx),
        "t_exact": t1 - t0,
        "t_hll": t3 - t2,
    }


def _print_table(exact: float, hll: float, t_exact: float, t_hll: float) -> None:
    print("Результати порівняння:")
    print(f"{'':25}{'Точний підрахунок':>18}   {'HyperLogLog':>10}")
    print(f"{'Унікальні елементи':25}{exact:18.1f}   {hll:10.1f}")
    print(f"{'Час виконання (сек.)':25}{t_exact:18.2f}   {t_hll:10.2f}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Порівняння точного підрахунку унікальних IP та HyperLogLog (потоково)."
    )
    parser.add_argument("--path", default="./lms-stage-access.log", help="Шлях до лог-файлу")
    parser.add_argument("--p", type=int, default=14, help="Параметр точності HLL (m=2^p)")
    args = parser.parse_args()

    res = benchmark(args.path, p=args.p)
    _print_table(res["exact"], res["hll"], res["t_exact"], res["t_hll"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

