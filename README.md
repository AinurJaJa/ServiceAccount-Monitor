# Service Account Monitoring System

## Overview
Automated security monitoring and response system for detecting suspicious activity in service accounts within Active Directory environment.

## Features
- **Behavioral Analysis**: Creates baseline profiles for each service account
- **Anomaly Detection**: 
  - Off-hours logon activity
  - Access from unauthorized workstations
  - Unusual logon frequency
  - Privileged group membership
  - Network anomalies
- **Risk Scoring**: Multi-level risk assessment (Low, Medium, High, Critical)
- **Auto-Remediation**: Automatic session termination and account protection
- **Incident Management**: Full incident lifecycle tracking
- **SIEM Integration**: Real-time security event forwarding

## Quick Start
1. Configure parameters in `$Config` section
2. Run the script with appropriate permissions
3. Monitor security incidents and audit logs

## Requirements
- Active Directory Module
- PSSQLite Module
- Network Security permissions

## Configuration
Edit the `$Config` hashtable to match your environment:
- Service Account OUs
- Normal work hours
- Allowed workstations
- Risk thresholds
- Notification settings

## License
Security Operations Team