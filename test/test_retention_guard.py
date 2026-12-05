"""Legacy retention must never delete without a verified coverage mechanism."""

from unittest.mock import Mock

import pytest

from manyfaced.db.storage import PostgreSQLStorage, SQLiteStorage


@pytest.mark.parametrize('backend', [SQLiteStorage, PostgreSQLStorage])
@pytest.mark.parametrize('method', ['delete_old_records', 'archive_old_records'])
@pytest.mark.parametrize('days', [-1, 0, 90, 100000])
def test_legacy_retention_is_unconditionally_disabled(backend, method, days):
    storage = object.__new__(backend)
    storage._conn = Mock()
    with pytest.raises(RuntimeError, match='verified'):
        getattr(storage, method)(days=days)
    storage._conn.assert_not_called()
    storage._conn.execute.assert_not_called()
    storage._conn.cursor.assert_not_called()
    storage._conn.commit.assert_not_called()
