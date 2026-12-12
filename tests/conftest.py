import pytest
from app import database

@pytest.fixture(autouse=True)
def sqlite_db(tmp_path):
    database.configure(f"sqlite:///{tmp_path / 'test.db'}")
    database.initialize_database()
    yield
    database.close_engine()
    