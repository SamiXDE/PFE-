import os
import sys
from pathlib import Path
from dotenv import load_dotenv

# Charger les variables d'environnement
load_dotenv()

# Ajouter le dossier courant au path
sys.path.insert(0, str(Path(__file__).parent))

from basedonnee.db import engine, Base, SessionLocal
from basedonnee.models import User, Role
import bcrypt

def get_password_hash(password: str) -> str:
    """Hash password using bcrypt directly."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password using bcrypt."""
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def init_db():
    """Initialise la base de données et crée l'admin par défaut."""
    
    print("=" * 60)
    print("  PFE Pentest Assistant - Database Initialization")
    print("=" * 60)
    
    # Créer les tables
    print("\n[1/3] Creating database tables...")
    Base.metadata.create_all(bind=engine)
    print("      ✓ Tables created successfully")
    
    # Créer l'admin par défaut
    print("\n[2/3] Creating default admin user...")
    
    db = SessionLocal()
    try:
        # Vérifier s'il existe déjà un admin
        existing_admin = db.query(User).filter(User.is_admin == True).first()
        
        if existing_admin:
            print(f"      ⚠ Admin user already exists: {existing_admin.username}")
        else:
            # Récupérer les variables d'environnement
            admin_username = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
            admin_email = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@pentest.local")
            admin_password = os.getenv("DEFAULT_ADMIN_PASSWORD", "Admin123!")
            
            # Créer l'utilisateur admin
            admin_user = User(
                username=admin_username,
                email=admin_email,
                hashed_password=get_password_hash(admin_password),
                is_active=True,
                is_admin=True,
                plan="enterprise",
            )
            
            db.add(admin_user)
            db.commit()
            db.refresh(admin_user)
            
            print(f"      ✓ Admin user created:")
            print(f"        - Username: {admin_username}")
            print(f"        - Email:    {admin_email}")
            print(f"        - Password: {admin_password}")
            print(f"        ⚠️  Please change the password after first login!")
        
        # Créer un rôle admin s'il n'existe pas
        print("\n[3/3] Setting up roles...")
        
        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if not admin_role:
            admin_role = Role(
                name="admin",
                description="Administrator with full access to all features"
            )
            db.add(admin_role)
            
            user_role = Role(
                name="user",
                description="Regular user with standard access"
            )
            db.add(user_role)
            
            db.commit()
            print("      ✓ Roles created: admin, user")
        else:
            print("      ✓ Roles already exist")
        
        # Afficher le résumé
        print("\n" + "=" * 60)
        print("  Initialization Complete!")
        print("=" * 60)
        
        # Compter les utilisateurs
        total_users = db.query(User).count()
        total_admins = db.query(User).filter(User.is_admin == True).count()
        
        print(f"\n  Database Statistics:")
        print(f"    - Total Users:  {total_users}")
        print(f"    - Admin Users:  {total_admins}")
        
        print("\n  Next Steps:")
        print(f"    1. Start the backend: python api_server.py")
        print(f"    2. Start the frontend: cd frontend/cyber-pentest-hub && bun run dev")
        print(f"    3. Login with admin credentials at http://localhost:5173/login")
        print(f"    4. Change the default admin password immediately!")
        
    except Exception as e:
        db.rollback()
        print(f"\n  ❌ Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    finally:
        db.close()
    
    print("\n" + "=" * 60 + "\n")

if __name__ == "__main__":
    init_db()
