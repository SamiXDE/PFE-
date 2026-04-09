from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from .db import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    plan = Column(String, default="free", nullable=False)
    created_at = Column(DateTime, default=func.now())
    pentest_scans = relationship("PentestScan", back_populates="user")
    attack_surface_scans = relationship("AttackSurfaceScan", back_populates="user")
    targets = relationship("Target", back_populates="user")
    roles = relationship("UserRole", back_populates="user")
    files = relationship("File", back_populates="user")
    sessions = relationship("Session", back_populates="user")
    settings = relationship("UserSetting", back_populates="user")
    tool_runs = relationship("ToolRun", back_populates="user", cascade="all, delete-orphan")

class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, unique=True, index=True, nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    user = relationship("User", back_populates="targets")
    pentest_scans = relationship("PentestScan", back_populates="target")
    attack_surface_scans = relationship("AttackSurfaceScan", back_populates="target")

class PentestScan(Base):
    """Scans orchestrateur / pentest génériques (page Scans, résultats simple_scan)."""
    __tablename__ = "pentest_scans"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String, unique=True, index=True, nullable=False)
    domain = Column(String, index=True, nullable=False)
    status = Column(String, default="queued")
    started_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)
    result_file = Column(String, nullable=True)
    error = Column(Text, nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=True)
    user = relationship("User", back_populates="pentest_scans")
    target = relationship("Target", back_populates="pentest_scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    ports = relationship("Port", back_populates="scan", cascade="all, delete-orphan")
    technologies = relationship("Technology", back_populates="scan", cascade="all, delete-orphan")

class AttackSurfaceScan(Base):
    """Scans surface d’attaque uniquement (préfixe as_, page Attack Surface)."""
    __tablename__ = "attack_surface_scans"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String, unique=True, index=True, nullable=False)
    domain = Column(String, index=True, nullable=False)
    status = Column(String, default="queued")
    started_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)
    result_file = Column(String, nullable=True)
    error = Column(Text, nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=True)
    user = relationship("User", back_populates="attack_surface_scans")
    target = relationship("Target", back_populates="attack_surface_scans")
    reports = relationship("Report", back_populates="scan")
    tags = relationship("ScanTag", back_populates="scan")
    files = relationship("File", back_populates="scan")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("pentest_scans.id"))
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    severity = Column(String, nullable=True)
    found_at = Column(DateTime, default=func.now())
    scan = relationship("PentestScan", back_populates="vulnerabilities")
    tags = relationship("VulnerabilityTag", back_populates="vulnerability")

class Port(Base):
    __tablename__ = "ports"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("pentest_scans.id"))
    port = Column(Integer, nullable=False)
    protocol = Column(String, nullable=True)
    state = Column(String, nullable=True)
    service = Column(String, nullable=True)
    risk = Column(String, nullable=True)
    scan = relationship("PentestScan", back_populates="ports")

class Technology(Base):
    __tablename__ = "technologies"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("pentest_scans.id"))
    name = Column(String, nullable=False)
    version = Column(String, nullable=True)
    category = Column(String, nullable=True)
    risk = Column(String, nullable=True)
    scan = relationship("PentestScan", back_populates="technologies")

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    scan_id = Column(Integer, ForeignKey("attack_surface_scans.id"), nullable=True)
    type = Column(String, nullable=False)  # critical, warning, info, success
    title = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=func.now())
    read = Column(Boolean, default=False)

class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String, nullable=False)
    details = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=func.now())

class Role(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    description = Column(Text, nullable=True)
    users = relationship("UserRole", back_populates="role")

class UserRole(Base):
    __tablename__ = "user_roles"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    role_id = Column(Integer, ForeignKey("roles.id"))
    assigned_at = Column(DateTime, default=func.now())
    user = relationship("User", back_populates="roles")
    role = relationship("Role", back_populates="users")

class Session(Base):
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    token = Column(String, unique=True, nullable=False)
    ip_address = Column(String, nullable=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=True)
    user = relationship("User", back_populates="sessions")

class Report(Base):
    __tablename__ = "reports"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("attack_surface_scans.id"))
    file_path = Column(String, nullable=False)
    format = Column(String, nullable=False)  # pdf, html, json, etc.
    created_at = Column(DateTime, default=func.now())
    scan = relationship("AttackSurfaceScan", back_populates="reports")

class File(Base):
    __tablename__ = "files"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    scan_id = Column(Integer, ForeignKey("attack_surface_scans.id"), nullable=True)
    file_path = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    uploaded_at = Column(DateTime, default=func.now())
    user = relationship("User", back_populates="files")
    scan = relationship("AttackSurfaceScan", back_populates="files")

class Tag(Base):
    __tablename__ = "tags"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    description = Column(Text, nullable=True)
    scans = relationship("ScanTag", back_populates="tag")
    vulnerabilities = relationship("VulnerabilityTag", back_populates="tag")

class ScanTag(Base):
    __tablename__ = "scan_tags"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("attack_surface_scans.id"))
    tag_id = Column(Integer, ForeignKey("tags.id"))
    scan = relationship("AttackSurfaceScan", back_populates="tags")
    tag = relationship("Tag", back_populates="scans")

class VulnerabilityTag(Base):
    __tablename__ = "vulnerability_tags"
    id = Column(Integer, primary_key=True, index=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id"))
    tag_id = Column(Integer, ForeignKey("tags.id"))
    vulnerability = relationship("Vulnerability", back_populates="tags")
    tag = relationship("Tag", back_populates="vulnerabilities")

class UserSetting(Base):
    __tablename__ = "user_settings"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    key = Column(String, nullable=False)
    value = Column(String, nullable=True)
    user = relationship("User", back_populates="settings")


class Announcement(Base):
    __tablename__ = "announcements"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    content = Column(Text, nullable=False)
    excerpt = Column(Text, nullable=True)
    media_type = Column(String, nullable=False, default="none")  # image, video, audio, none
    media_url = Column(String, nullable=True)
    is_published = Column(Boolean, default=True, nullable=False)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())


class ToolRun(Base):
    __tablename__ = "tool_runs"
    id = Column(Integer, primary_key=True, index=True)
    run_id = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_slug = Column(String(100), nullable=False, index=True)
    script_name = Column(String(255), nullable=True)
    target = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="queued", index=True)
    findings_count = Column(Integer, nullable=False, default=0)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User", back_populates="tool_runs")
    findings = relationship("ToolRunFinding", back_populates="tool_run", cascade="all, delete-orphan")


class ToolRunFinding(Base):
    __tablename__ = "tool_run_findings"
    id = Column(Integer, primary_key=True, index=True)
    tool_run_id = Column(Integer, ForeignKey("tool_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = Column(String(20), nullable=False)
    title = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    cwe = Column(String(50), nullable=True)

    tool_run = relationship("ToolRun", back_populates="findings")
