"""Маршрут хранилища: обычный корень и зоны из media_zones.yaml.

Удалённая зона пишет только туда. Чтение, пока файла на той стороне нет,
берёт местный корень — так перенос не прячет уже лежащие страницы.
"""

from __future__ import annotations

import logging
from io import BytesIO
from typing import BinaryIO

from core.shared.media_zone_http import zone_delete, zone_meta, zone_open, zone_save
from core.shared.media_zones import MediaZone, match_media_zone
from core.shared.parsed_pages import delete_page, fetch_page, is_page_body, page_size, upsert_page

from .base import BaseStorage
from .local import LocalFileStorage

logger = logging.getLogger('media_server.storage')


class RoutedStorage(BaseStorage):
    def __init__(self, local: LocalFileStorage, zones: tuple[MediaZone, ...]):
        self._local = local
        self._zones = zones
        self._local_zones: dict[str, LocalFileStorage] = {}

    def uses_accel(self, path: str) -> bool:
        """nginx X-Accel видит только обычный корень. Чужой диск и чужой сервер — нет."""
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return True
        if zone.mode in {'local', 'database'}:
            return False
        exists, _size = zone_meta(zone.base_url, zone.key, path)
        return not exists

    def _zone_local(self, zone: MediaZone) -> LocalFileStorage:
        storage = self._local_zones.get(zone.prefix)
        if storage is None:
            storage = LocalFileStorage(zone.root, create=False)
            self._local_zones[zone.prefix] = storage
        return storage

    def _remote_exists(self, zone: MediaZone, path: str) -> bool:
        exists, _size = zone_meta(zone.base_url, zone.key, path)
        return exists

    def save(self, path: str, content: BinaryIO) -> str:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.save(path, content)
        if zone.mode == 'local':
            return self._zone_local(zone).save(path, content)
        if zone.mode == 'database':
            return self._save_database(zone, path, content)
        saved = zone_save(zone.base_url, zone.key, path, content)
        logger.info('Файл зоны записан на %s: %s', zone.base_url, path)
        return saved

    def open(self, path: str) -> BinaryIO:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.open(path)
        if zone.mode == 'local':
            return self._zone_local(zone).open(path)
        if zone.mode == 'database':
            return self._open_database(zone, path)
        if self._remote_exists(zone, path):
            return zone_open(zone.base_url, zone.key, path)
        return self._local.open(path)

    def delete(self, path: str) -> bool:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.delete(path)
        if zone.mode == 'local':
            return self._zone_local(zone).delete(path)
        if zone.mode == 'database':
            removed = delete_page(path)
            if zone.root:
                removed = self._zone_local(zone).delete(path) or removed
            return removed
        remote_deleted = zone_delete(zone.base_url, zone.key, path)
        local_deleted = self._local.delete(path)
        return remote_deleted or local_deleted

    def exists(self, path: str) -> bool:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.exists(path)
        if zone.mode == 'local':
            return self._zone_local(zone).exists(path)
        if zone.mode == 'database':
            if page_size(path) is not None:
                return True
            return bool(zone.root) and self._zone_local(zone).exists(path)
        if self._remote_exists(zone, path):
            return True
        return self._local.exists(path)

    def size(self, path: str) -> int:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.size(path)
        if zone.mode == 'local':
            return self._zone_local(zone).size(path)
        if zone.mode == 'database':
            stored = page_size(path)
            if stored is not None:
                return stored
            return self._zone_local(zone).size(path) if zone.root else 0
        exists, remote_size = zone_meta(zone.base_url, zone.key, path)
        if exists:
            return remote_size
        return self._local.size(path)

    def full_path(self, path: str) -> str:
        zone = match_media_zone(path, self._zones)
        if zone is None:
            return self._local.full_path(path)
        if zone.mode == 'local':
            return self._zone_local(zone).full_path(path)
        if zone.mode == 'database':
            if zone.root and page_size(path) is None:
                return self._zone_local(zone).full_path(path)
            return path
        exists, _size = zone_meta(zone.base_url, zone.key, path)
        if exists:
            return path
        return self._local.full_path(path)

    def _save_database(self, zone: MediaZone, path: str, content: BinaryIO) -> str:
        data = content.read()
        if is_page_body(data):
            upsert_page(path, data, overwrite=True)
            logger.info('Страница записана в базу: %s (%d байт)', path, len(data))
            return path
        if zone.root:
            return self._zone_local(zone).save(path, BytesIO(data))
        raise OSError(f'В зону базы попадает только текст страницы: {path}')

    def _open_database(self, zone: MediaZone, path: str) -> BinaryIO:
        data = fetch_page(path)
        if data is not None:
            return BytesIO(data)
        if zone.root:
            return self._zone_local(zone).open(path)
        raise FileNotFoundError(path)

    def is_available(self) -> bool:
        return self._local.is_available()
