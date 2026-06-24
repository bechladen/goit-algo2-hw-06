from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class BloomFilter:
    size: int
    num_hashes: int
    _bit_array: bytearray = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.size, int) or self.size <= 0:
            raise ValueError("size має бути додатним цілим числом")
        if not isinstance(self.num_hashes, int) or self.num_hashes <= 0:
            raise ValueError("num_hashes має бути додатним цілим числом")

        self._bit_array = bytearray((self.size + 7) // 8)

    def _set_bit(self, index: int) -> None:
        byte_idx = index >> 3
        bit_mask = 1 << (index & 7)
        self._bit_array[byte_idx] |= bit_mask

    def _get_bit(self, index: int) -> int:
        byte_idx = index >> 3
        bit_mask = 1 << (index & 7)
        return 1 if (self._bit_array[byte_idx] & bit_mask) else 0

    @staticmethod
    def _hash64(value: str, *, person: bytes) -> int:
        # Швидкий і стабільний 64-бітний хеш від «сирого» рядка (без попереднього хешування).
        d = hashlib.blake2b(value.encode("utf-8"), digest_size=8, person=person).digest()
        return int.from_bytes(d, byteorder="little", signed=False)

    def _indexes(self, item: str):
        h1 = self._hash64(item, person=b"bf_hash_1")
        h2 = self._hash64(item, person=b"bf_hash_2")
        if h2 == 0:
            h2 = 0x9E3779B97F4A7C15  # щоб крок не був нульовим
        for i in range(self.num_hashes):
            yield (h1 + i * h2) % self.size

    def add(self, item: str) -> None:
        for idx in self._indexes(item):
            self._set_bit(idx)

    def contains(self, item: str) -> bool:
        for idx in self._indexes(item):
            if self._get_bit(idx) == 0:
                return False
        return True

    def __contains__(self, item: object) -> bool:
        if not isinstance(item, str):
            return False
        return self.contains(item)


def check_password_uniqueness(bloom: BloomFilter, new_passwords: list[Any]) -> dict[str, str]:
    """
    Повертає мапу пароль -> статус:
    - "вже використаний" / "унікальний"
    - також "порожній" / "некоректний" для порожніх/некоректних значень
    """
    results: dict[str, str] = {}

    for raw in new_passwords:
        if raw is None:
            results["None"] = "некоректний"
            continue

        password = raw if isinstance(raw, str) else str(raw)
        if password.strip() == "":
            results[password] = "порожній"
            continue

        if bloom.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
            bloom.add(password)

    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        if status == "вже використаний":
            print(f"Пароль '{password}' — вже використаний.")
        elif status == "унікальний":
            print(f"Пароль '{password}' — унікальний.")
        elif status == "порожній":
            print(f"Пароль '{password}' — порожній.")
        else:
            print(f"Пароль '{password}' — некоректний.")

