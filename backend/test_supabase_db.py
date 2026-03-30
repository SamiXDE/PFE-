from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Connexion à Supabase PostgreSQL via pooling
SQLALCHEMY_DATABASE_URL = "postgresql+psycopg2://postgres.wyvqdkpnagegqvlfkfbe:houssam%40%40ayman%40%40sami%40%40estsafi1234%40%40@aws-1-eu-west-1.pooler.supabase.com:6543/postgres"

engine = create_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class TestUser(Base):
    __tablename__ = "test_users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True, nullable=False)
    role = Column(String, default="user", nullable=False)  # 'user' ou 'admin'

if __name__ == "__main__":
    print("Tentative de création de la table test_users...")
    Base.metadata.create_all(bind=engine)
    print("Terminé. Vérifie dans Supabase si la table test_users existe.")
