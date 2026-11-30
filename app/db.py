"""Database engine, session management, and schema initialization."""

from collections.abc import Generator
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import Settings, get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for SQLite or Postgres."""
    is_sqlite = database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False} if is_sqlite else {}

    engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
    )

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

    return engine


_settings = get_settings()
engine = create_db_engine(_settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create database tables and apply safe additive column migrations."""
    import app.models  # noqa: F401 - ensures models are registered on Base.metadata

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)

    if active_engine.dialect.name == "sqlite":
        with active_engine.begin() as conn:
            cols = {
                row[1]
                for row in conn.execute(text("PRAGMA table_info(scan_reports)")).fetchall()
            }
            if cols and "pillar_scores_json" not in cols:
                conn.execute(
                    text(
                        "ALTER TABLE scan_reports ADD COLUMN pillar_scores_json JSON NOT NULL DEFAULT '{}'"
                    )
                )
            if cols and "readiness_json" not in cols:
                conn.execute(
                    text(
                        "ALTER TABLE scan_reports ADD COLUMN readiness_json JSON NOT NULL DEFAULT '{}'"
                    )
                )


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def configure_db(settings: Settings) -> sessionmaker[Session]:
    """Reconfigure engine and session factory (useful for tests or config overrides)."""
    global engine, SessionLocal
    engine = create_db_engine(settings.database_url)
    SessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    init_db(engine)
    return SessionLocal
