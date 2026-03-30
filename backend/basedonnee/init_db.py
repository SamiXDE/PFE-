from .db import Base, engine
from . import models  # noqa: F401 — enregistre tous les modèles sur Base.metadata

# Création des tables dans la base de données
Base.metadata.create_all(bind=engine)
print("Base de données et tables créées avec succès.")

