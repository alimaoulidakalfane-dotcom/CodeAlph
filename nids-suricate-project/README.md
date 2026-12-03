# Task 4: Network Intrusion Detection System (NIDS)

Implémentation complète d'un **Network Intrusion Detection System (NIDS)** basé sur **Suricata** et **Python**, couvrant la détection par règles personnalisées, la surveillance continue, la réponse automatisée sécurisée et la visualisation via un tableau de bord HTML.

## Objectifs couverts

1. **Déploiement NIDS** : Configuration et validation des règles Suricata pour l'inspection du trafic réseau.
2. **Règles & Alertes personnalisées** : Détection des scans de reconnaissance (ICMP sweep), tentatives de force brute SSH, scanners web automatisés (`User-Agent`) et exposition d'authentification HTTP Basic en clair.
3. **Surveillance continue** : Lecture en temps réel des événements JSON (`eve.json`) avec filtrage par sévérité.
4. **Réponse automatisée** : Moteur de réponse avec liste blanche (`allowlist`), protection des adresses non routables/locales, journalisation d'audit (`nids_response.log`) et mode simulation (`dry-run`) activé par défaut avant toute action pare-feu (`iptables` / `netsh`).
5. **Visualisation** : Génération automatique d'un rapport SOC HTML (`nids_dashboard.html`) affichant les indicateurs clés, les signatures les plus déclenchées, les IP sources et les alertes récentes.

## Utilisation rapide (Windows / PowerShell ou Linux)

### Générer les règles, simuler des alertes et créer le dashboard
```powershell
python nids_all_in_one.py --sim