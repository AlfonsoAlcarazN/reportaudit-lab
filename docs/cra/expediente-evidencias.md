# Expediente de evidencias — ReportAudit 1.0.0

- Repositorio: https://github.com/AlfonsoAlcarazN/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-12-13
- Responsable: Alfonso Alcaraz Navarro

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA en verde en `v1.0.0`; Grype y Trivy «después» (`0` vulnerabilidades); VEX (`CVE-2024-34069`) | https://github.com/AlfonsoAlcarazN/reportaudit-lab/tree/v1.0.0/docs/evidencias | Abrir `docs/evidencias/grype-despues.txt`, `trivy-despues.txt` y `reportaudit.openvex.json`; ejecutar `trivy fs --scanners vuln,secret .` sobre la etiqueta `v1.0.0` |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría (`#20`: consulta parametrizada, `subprocess.run` sin shell, `yaml.safe_load`, `pbkdf2_hmac`, secretos en `os.environ`) | https://github.com/AlfonsoAlcarazN/reportaudit-lab/pull/20 | Revisar *Files changed* del PR #20 y comprobar `Security → Code scanning` (`is:closed` como `fixed`) |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de entorno; regla propia de Gitleaks y baseline (PR `#23`); *push protection* activado | https://github.com/AlfonsoAlcarazN/reportaudit-lab/pull/23 | Revisar `.gitleaks.toml` y `.gitleaksignore` en el PR #23; ejecutar `gitleaks git . -c .gitleaks.toml -v --redact` (`no leaks found`) |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX (`reportaudit-sbom.cdx.json`) atestado en la Release `v1.0.0` | https://github.com/AlfonsoAlcarazN/reportaudit-lab/releases/tag/v1.0.0 | Descargar los archivos de `v1.0.0` (`gh release download v1.0.0 --repo AlfonsoAlcarazN/reportaudit-lab`) y ejecutar `gh attestation verify reportaudit-1.0.0.tar.gz --repo AlfonsoAlcarazN/reportaudit-lab --predicate-type https://cyclonedx.org/bom` |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo (PR `#17`); actualización de dependencias fusionada (PR `#21`); puerta SCA obligatoria (`#24`) | https://github.com/AlfonsoAlcarazN/reportaudit-lab/pull/21 | Revisar `.github/dependabot.yml`, los archivos cambiados del PR `#21` y el check `SCA - pip-audit` en verde |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR (`#15`, `#24`); OpenSSF Scorecard semanal y en `main` (`#28`, puntuación `7.0/10`) | https://scorecard.dev/viewer/?uri=github.com/AlfonsoAlcarazN/reportaudit-lab | Consultar el visor público de Scorecard o la pestaña *Actions* (`Cadena de suministro segura` y `Scorecard (OpenSSF)`) |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador de aviso del simulacro `GHSA-7vjm-xgj6-3f3q` (visible solo para colaboradores; en un caso real se publicaría con la versión corregida) | https://github.com/AlfonsoAlcarazN/reportaudit-lab/security/advisories/GHSA-7vjm-xgj6-3f3q | Como colaborador del repositorio, abrir `Security → Advisories` y verificar el borrador con `CWE-89`, CVSS `7.5` (`high`), versiones `< 1.0.0` / `1.0.0` y créditos |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | `SECURITY.md` publicado en `main` (PR `#26`) y *private vulnerability reporting* activado | https://github.com/AlfonsoAlcarazN/reportaudit-lab/security/policy | Abrir `Security → Policy` en GitHub y comprobar los plazos de respuesta (3 / 10 / 90 días) y *safe harbour* |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | `SECURITY.md → Report a vulnerability` con enlace directo al canal privado | https://github.com/AlfonsoAlcarazN/reportaudit-lab/security/advisories/new | Abrir `Security` en el repositorio y comprobar que el botón **Report a vulnerability** está visible públicamente |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release `v1.0.0` firmada: `SHA256SUMS` y procedencia SLSA con Sigstore | https://github.com/AlfonsoAlcarazN/reportaudit-lab/releases/tag/v1.0.0 | Descargar la release y ejecutar `sha256sum -c SHA256SUMS` y `gh attestation verify reportaudit-1.0.0.tar.gz --repo AlfonsoAlcarazN/reportaudit-lab` |
| 11 | Período de soporte declarado | Art. 13.8 | `SECURITY.md → Supported versions`: soporte para `1.x` hasta `2031-10-31` (5 años) | https://github.com/AlfonsoAlcarazN/reportaudit-lab/blob/main/SECURITY.md | Leer la tabla *Supported versions* en `SECURITY.md` en la rama `main` |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica (no es un requisito literal) | Milestone «Lab 1 - Secure supply chain» con los 13 Issues cerrados; PRs aprobados por `sgtoartilleria`; protección de `main` | https://github.com/AlfonsoAlcarazN/reportaudit-lab/milestone/1 | Abrir el Milestone #1 y `Pull requests → Closed` para comprobar el enlace entre cada Issue y su PR aprobado |

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE
de conformidad y el marcado CE. Los estudiaste en la Práctica 2.
