import os
from dotenv import load_dotenv
from urllib.parse import quote_plus

# Charger les variables d'environnement
load_dotenv()

from sqlalchemy import create_engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import declarative_base, sessionmaker

# ── Configuration de la base de données ─────────────────────────
# Récupération des variables d'environnement
DB_USER = os.getenv("SUPABASE_DB_USER", "postgres.wyvqdkpnagegqvlfkfbe")
DB_PASSWORD = os.getenv("SUPABASE_DB_PASSWORD", "")
DB_HOST = os.getenv("SUPABASE_DB_HOST", "aws-1-eu-west-1.pooler.supabase.com")
DB_PORT = os.getenv("SUPABASE_DB_PORT", "6543")
DB_NAME = os.getenv("SUPABASE_DB_NAME", "postgres")

# Encoder le mot de passe pour les caractères spéciaux
encoded_password = quote_plus(DB_PASSWORD)

# URL de connexion à Supabase PostgreSQL
SQLALCHEMY_DATABASE_URL = f"postgresql+psycopg2://{DB_USER}:{encoded_password}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

# Délai connexion TCP (évite un blocage infini si Supabase / réseau est injoignable)
_db_connect_timeout = int(os.getenv("DB_CONNECT_TIMEOUT", "15"))

# Création du moteur de base de données
engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    pool_pre_ping=True,                                # Vérifie la connexion avant chaque requête
    pool_size=int(os.getenv("DB_POOL_SIZE", "10")),   # Connexions persistantes
    max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),  # Connexions burst temporaires
    pool_timeout=int(os.getenv("DB_POOL_TIMEOUT", "30")),  # Attente max avant TimeoutError
    pool_recycle=int(os.getenv("DB_POOL_RECYCLE", "1800")),  # Recycle périodique des connexions
    connect_args={"connect_timeout": _db_connect_timeout},
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    """Dépendance FastAPI pour obtenir une session de base de données."""
    db = SessionLocal()
    try:
        yield db
    finally:
        # Supabase / pooler peut fermer la connexion côté serveur : rollback() au close()
        # peut lever OperationalError ; la session est jetée de toute façon.
        try:
            db.close()
        except DBAPIError:
            pass
