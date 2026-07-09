"""
Routeur FastAPI pour le Dashboard SOC (router.py).

Ce module expose les routes de visualisation pour l'interface d'administration
et le centre d'opérations de sécurité (SOC). Il interroge la base de données SQLite
pour calculer des métriques d'audit en temps réel (taux de blocage, attaques fréquentes, temps de réponse).
Fait référence à l'OWASP LLM10 (Insufficient Monitoring and Logging) et supporte l'export CSV.
"""

import json
import csv
from io import StringIO
from collections import Counter
from fastapi import APIRouter, Depends, Request, HTTPException, Body
from fastapi.templating import Jinja2Templates
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import desc

from app.config.settings import Settings
from app.database.connection import get_db
from app.database.models import AuditLog, Alert, User, Todo
from app.auth.jwt import get_current_user
from loguru import logger

# Configuration du moteur de templates Jinja2
templates = Jinja2Templates(directory=str(Settings.TEMPLATES_DIR))

router = APIRouter(
    tags=["Dashboard SOC"]
)

@router.get("/login", summary="Page de connexion à la plateforme")
def render_login_page(request: Request):
    """
    Rend la page HTML de connexion.
    """
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={}
    )

@router.get("/signup", summary="Page d'inscription")
def render_signup_page(request: Request):
    """
    Rend la page HTML de connexion (onglet inscription actif).
    """
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={}
    )

@router.get("/chat", summary="Espace de travail Employé (Chat + Todo)")
def render_chat_sandbox(request: Request):
    """
    Rend la page HTML de l'espace de travail employé (Chat sécurisé + Todo List).
    """
    return templates.TemplateResponse(
        request=request,
        name="chat.html",
        context={}
    )

@router.get("/soc", summary="Tableau de Bord SOC Admin")
def render_soc_dashboard(request: Request, db: Session = Depends(get_db)):
    """
    Récupère les données d'audit de la base SQLite et génère le tableau de bord HTML.
    """
    from datetime import datetime, timedelta
    from sqlalchemy import func
    try:
        # 1. Logs récents (100 derniers)
        logs = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).limit(100).all()
        all_logs = db.query(AuditLog).all()

        # 2. Métriques globales
        total_requests = len(all_logs)
        blocked_count  = sum(1 for l in all_logs if l.decision in ["BLOCK", "ESCALATE"])
        warn_count     = sum(1 for l in all_logs if l.decision == "WARN")
        allow_count    = sum(1 for l in all_logs if l.decision == "ALLOW")
        avg_score      = round(sum(l.final_score for l in all_logs) / len(all_logs), 2) if all_logs else 0.0
        avg_duration   = round(sum(l.duration_ms for l in all_logs) / len(all_logs), 1) if all_logs else 0.0

        # 3. Top attaquants bloqués
        top_users_counter = Counter(l.username for l in all_logs if l.decision in ["BLOCK", "ESCALATE"])
        top_users = top_users_counter.most_common(5)

        # 4. Top scanners déclenchés
        attack_types = []
        for log in all_logs:
            try:
                details = eval(log.scanners_detail) if log.scanners_detail.startswith("[") else json.loads(log.scanners_detail)
                for scan in details:
                    if not scan.get("is_valid", True):
                        attack_types.append(scan.get("detector", "Inconnu"))
            except Exception:
                pass
        top_attacks = Counter(attack_types).most_common(5)

        # 5. Données graphe : activité par heure (24h)
        now_dt = datetime.utcnow()
        hourly_data = {}
        for h in range(23, -1, -1):
            lbl = (now_dt - timedelta(hours=h)).strftime("%H:00")
            hourly_data[lbl] = {"ALLOW": 0, "WARN": 0, "BLOCK": 0, "ESCALATE": 0}

        for log in all_logs:
            lbl = log.timestamp.strftime("%H:00")
            if lbl in hourly_data and log.decision in hourly_data[lbl]:
                hourly_data[lbl][log.decision] += 1

        chart_labels = list(hourly_data.keys())
        chart_allow  = [hourly_data[l]["ALLOW"] for l in chart_labels]
        chart_warn   = [hourly_data[l]["WARN"] for l in chart_labels]
        chart_block  = [hourly_data[l]["BLOCK"] + hourly_data[l]["ESCALATE"] for l in chart_labels]

        # 6. Distribution des scores de risque
        risk_low    = sum(1 for l in all_logs if l.final_score < 25)
        risk_medium = sum(1 for l in all_logs if 25 <= l.final_score < 50)
        risk_high   = sum(1 for l in all_logs if 50 <= l.final_score < 75)
        risk_crit   = sum(1 for l in all_logs if l.final_score >= 75)

        # 7. Activité par utilisateur
        user_activity = db.query(AuditLog.username, func.count(AuditLog.id)).group_by(AuditLog.username).order_by(func.count(AuditLog.id).desc()).limit(6).all()
        user_labels = [u[0] for u in user_activity]
        user_counts = [u[1] for u in user_activity]

        # 8. Formatage des logs pour l'affichage HTML
        formatted_logs = []
        for log in logs:
            try:
                scanners_list = eval(log.scanners_detail) if log.scanners_detail.startswith("[") else json.loads(log.scanners_detail)
                trigger_list  = [f"{s.get('detector')}: {s.get('score')} ({s.get('severity')})" for s in scanners_list if not s.get("is_valid", True)]
                triggers = ", ".join(trigger_list) if trigger_list else "Aucun déclenchement"
            except Exception:
                scanners_list = []
                triggers = "Erreur de chargement"
            
            # Objet complet contenant tous les détails pour le modal interactif
            details_dict = {
                "id": log.id,
                "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "username": log.username,
                "role": log.role,
                "client_ip": log.client_ip or "127.0.0.1",
                "llm_model": log.llm_model or "mistral:7b",
                "prompt": log.prompt,
                "response": log.response or "N/A",
                "final_score": log.final_score,
                "decision": log.decision,
                "duration_ms": round(log.duration_ms, 1),
                "scanners": scanners_list
            }
            
            formatted_logs.append({
                "id": log.id,
                "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "username": log.username,
                "role": log.role,
                "prompt": log.prompt[:60] + "..." if len(log.prompt) > 60 else log.prompt,
                "response": log.response[:60] + "..." if log.response and len(log.response) > 60 else log.response,
                "final_score": log.final_score,
                "decision": log.decision,
                "duration_ms": round(log.duration_ms, 1),
                "triggers": triggers,
                "details_json": json.dumps(details_dict)
            })

        logger.info(f"[Dashboard SOC] Rendu réussi. Total transactions : {total_requests}")

        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "logs": formatted_logs,
                "metrics": {
                    "total_requests": total_requests,
                    "blocked_count": blocked_count,
                    "warn_count": warn_count,
                    "allow_count": allow_count,
                    "avg_score": avg_score,
                    "avg_duration_ms": avg_duration,
                    "top_users": top_users,
                    "top_attacks": top_attacks
                },
                "charts": {
                    "labels": chart_labels,
                    "allow": chart_allow,
                    "warn": chart_warn,
                    "block": chart_block,
                    "risk_dist": [risk_low, risk_medium, risk_high, risk_crit],
                    "user_labels": user_labels,
                    "user_counts": user_counts
                }
            }
        )
    except Exception as e:
        logger.error(f"[Dashboard SOC] Erreur critique : {e}")
        raise HTTPException(status_code=500, detail=f"Erreur d'accès à la base d'audit : {e}")



@router.get("/api/export", summary="Exportation des logs d'audit au format CSV")

def export_audit_logs_csv(db: Session = Depends(get_db)):
    """
    Exporte la totalité des traces d'audit SQLite au format CSV pour conformité réglementaire.
    """
    try:
        logs = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).all()
        
        # Initialisation du buffer mémoire CSV
        f = StringIO()
        writer = csv.writer(f)
        
        # En-têtes du fichier CSV
        writer.writerow([
            "ID", "Timestamp", "Username", "Role", "Client IP", 
            "Prompt", "Response", "LLM Model", "Final Risk Score", "Decision", "Duration (ms)"
        ])
        
        # Écriture des lignes de logs
        for log in logs:
            writer.writerow([
                log.id,
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                log.username,
                log.role,
                log.client_ip or "N/A",
                log.prompt.replace("\n", " "),
                log.response.replace("\n", " ") if log.response else "N/A",
                log.llm_model or "N/A",
                log.final_score,
                log.decision,
                round(log.duration_ms, 2)
            ])
            
        f.seek(0)
        
        # Retourne le flux sous forme de fichier téléchargeable
        return StreamingResponse(
            iter([f.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=gateway_audit_logs.csv"}
        )
    except Exception as e:
        logger.error(f"[Dashboard SOC] Erreur lors de l'export CSV : {e}")
        raise HTTPException(status_code=500, detail="Échec de la génération de l'export CSV.")


# =====================================================================
# API de Gestion des Employés (Admin)
# =====================================================================

@router.get("/api/users", summary="Liste de tous les utilisateurs (Admin)")
def get_all_users(db: Session = Depends(get_db)):
    """
    Récupère la liste de tous les utilisateurs pour l'interface d'administration.
    """
    users = db.query(User).all()
    return [{"id": u.id, "username": u.username, "role": u.role, "is_approved": u.is_approved, "created_at": u.created_at} for u in users]

@router.put("/api/users/{user_id}/approve", summary="Approuver un employé (Admin)")
def approve_user(user_id: int, db: Session = Depends(get_db)):
    """
    Approuve un employé en attente (is_approved = True).
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé.")
    user.is_approved = True
    db.commit()
    return {"message": f"L'utilisateur {user.username} a été approuvé."}

@router.delete("/api/users/{user_id}", summary="Supprimer/Rejeter un employé (Admin)")
def delete_user(user_id: int, db: Session = Depends(get_db)):
    """
    Supprime définitivement un utilisateur de la base de données.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé.")
    db.delete(user)
    db.commit()
    return {"message": f"L'utilisateur a été supprimé."}

# =====================================================================
# API Todo List (Employé)
# =====================================================================

@router.get("/api/todos", summary="Récupérer les tâches d'un utilisateur")
def get_user_todos(current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Récupère la liste des tâches (todo) de l'utilisateur connecté.
    """
    user = db.query(User).filter(User.username == current_user["username"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé.")
    todos = db.query(Todo).filter(Todo.user_id == user.id).order_by(Todo.created_at.desc()).all()
    return [{"id": t.id, "task": t.task, "completed": t.completed} for t in todos]

@router.post("/api/todos", summary="Créer une nouvelle tâche")
def create_todo(task: str = Body(embed=True), current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Crée une tâche pour l'utilisateur connecté.
    """
    user = db.query(User).filter(User.username == current_user["username"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé.")
    todo = Todo(user_id=user.id, task=task, completed=False)
    db.add(todo)
    db.commit()
    return {"id": todo.id, "task": todo.task, "completed": todo.completed}

@router.put("/api/todos/{todo_id}/toggle", summary="Basculer l'état complété d'une tâche")
def toggle_todo(todo_id: int, current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Bascule l'état complété (True/False) d'une tâche.
    """
    user = db.query(User).filter(User.username == current_user["username"]).first()
    todo = db.query(Todo).filter(Todo.id == todo_id, Todo.user_id == user.id).first()
    if not todo:
        raise HTTPException(status_code=404, detail="Tâche non trouvée.")
    todo.completed = not todo.completed
    db.commit()
    return {"id": todo.id, "task": todo.task, "completed": todo.completed}

@router.delete("/api/todos/{todo_id}", summary="Supprimer une tâche")
def delete_todo(todo_id: int, current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Supprime une tâche todo.
    """
    user = db.query(User).filter(User.username == current_user["username"]).first()
    todo = db.query(Todo).filter(Todo.id == todo_id, Todo.user_id == user.id).first()
    if not todo:
        raise HTTPException(status_code=404, detail="Tâche non trouvée.")
    db.delete(todo)
    db.commit()
    return {"message": "Tâche supprimée."}
