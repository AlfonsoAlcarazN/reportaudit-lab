# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Alfonso Alcaraz Navarro
- **Repositorio:** https://github.com/AlfonsoAlcarazN/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.4 LTS (WSL2), Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41-42 | Inyección SQL por concatenación de cadena en consulta SQLite | `request.args.get("cliente", "")` (`servicio.py:41`) -> `nombre_cliente` | `cursor.execute(query)` (`reporte_auditoria.py:42`) |
| 2 | `convertir_a_pdf` | 50-51 | Inyección de comandos en la shell del sistema (`;`, `&`, `\|`) | `request.args.get("archivo", "")` (`servicio.py:53`) -> `nombre_archivo` | `os.system(comando)` (`reporte_auditoria.py:51`) |
| 3 | `cargar_configuracion` | 33 | Deserialización YAML insegura con `yaml.Loader` completo | Archivo YAML `ruta_config` (`servicio.py:22-23`) | `yaml.load(f, Loader=yaml.Loader)` (`reporte_auditoria.py:33`) |
| 4 | `hash_password_legacy` | 57 | Hash criptográfico débil (`MD5`) y sin sal (*salt*) aleatoria | Parámetro `password` (`reporte_auditoria.py:55`) | `hashlib.md5(password.encode()).hexdigest()` (`reporte_auditoria.py:57`) |
| 5 | Módulo / `notificar_cliente` | 21-22, 62 | Credenciales en texto claro en el código (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`) y exposición parcial en log | Constantes literales (`reporte_auditoria.py:21-22`) | Repositorio Git y `print(...)` (`reporte_auditoria.py:62`) |

**Impacto en el negocio:**
1. **Inyección SQL (`buscar_reportes_cliente`):** Un atacante puede leer, alterar o extraer todos los reportes de cualquier cliente de `reportes.db`. (Comprobado con `cliente=o'brien_ltd`: error 500 y `sqlite3.OperationalError: near "brien_ltd": syntax error`).
2. **Inyección de comandos (`convertir_a_pdf`):** Un atacante puede ejecutar comandos arbitrarios en el servidor (RCE), comprometiendo el sistema y los archivos locales.
3. **YAML inseguro (`cargar_configuracion`):** Si un atacante modifica o suministra un archivo YAML malicioso, `yaml.Loader` permite instanciar objetos Python arbitrarios y ejecutar código.
4. **Hash MD5 sin sal (`hash_password_legacy`):** Si se filtran los hashes, un atacante puede recuperar las contraseñas rápidamente por fuerza bruta o tablas arcoíris.
5. **Secretos expuestos (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`):** Cualquiera con acceso al repositorio público obtiene credenciales reales de mensajería y SMTP para suplantar envíos o abusar de los servicios externos.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ (`pythonsecurity:S3649`) | ✓ (`pythonsecurity:S3649`) | ✓ (`py/sql-injection`) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ (`pythonsecurity:S2076`) | ✓ (`pythonsecurity:S2076`) | ✓ (`py/command-line-injection`) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ (`avoid-pyyaml-load`) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`python:S4790`) | ✓ (`py/weak-sensitive-data-hashing`) | ✓ (`insecure-hash-algorithm-md5`, `md5-used-as-password`) | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✓ (`py/clear-text-logging-sensitive-data` en L62) | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ (`python:S2068`) | ✓ (`python:S2068`, `secrets:S7552`) | ✓ (`python:S2068`, `secrets:S7552`) | ✗ | ✗ | ✗ |

**Conclusión de la matriz** (Parte L): Ninguna herramienta por sí sola detectó los 6 hallazgos (H1–H6): SonarQube Cloud/IDE conectado detectó H1, H2, H4 y H6 pero no H3 ni H5; CodeQL detectó H1, H2, H4 y el log de H5 pero no H3 ni H6; Semgrep solo detectó H3 y H4; Trivy no detectó ninguno de los secretos propios (H5 y H6). Solo la combinación de herramientas (defensa en profundidad) junto con la auditoría manual humana cubre todo.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (`Flask`, `PyYAML`) |
| Componentes Python en el SBOM | 9 (`blinker`, `click`, `colorama`, `flask`, `itsdangerous`, `jinja2`, `markupsafe`, `pyyaml`, `werkzeug`) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 acciones `github-action` (`actions/checkout@v6`, `SonarSource/sonarqube-scan-action@v7`, `github/codeql-action/init@v4`, `analyze@v4`), procedentes de `.github/workflows/cadena-suministro.yml` (más 2 entradas de archivo) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | `CycloneDX`, `1.7` |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 (CVE-2024-34069) | High | 3.0.3 | No: afecta al depurador interactivo (`debug=True`); `app/servicio.py:64` fija `debug=False` (documentado en VEX) | Actualizar con Dependabot + documentar en VEX |
| `werkzeug` | 3.0.1 | Transitiva (`# via flask`) | GHSA-q34m-jh98-gwm2, GHSA-f9vj-2wh5-fj8j, GHSA-29vq-49wr-vm6x, GHSA-hgf8-39gv-g3f2, GHSA-87hc-h4r5-73f7, GHSA-g6x2-hccm-hh4m | Medium | 3.0.6–3.1.9 | No directamente (afectan a parseo multipart/formularios o rutas Windows `safe_join`), pero el coste de actualizar es bajo | Actualizar con Dependabot |
| `jinja2` | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj, GHSA-h5c8-rqwp-cp95, GHSA-q2x7-8rv6-6q7h, GHSA-cpwx-vrp4-4pq7, GHSA-gmj6-6f8f-6699 | Medium | 3.1.3–3.1.6 | No: afectan a plantillas/sandbox/filtros Jinja2; ReportAudit devuelve JSON con `jsonify` (`app/servicio.py`) | Actualizar con Dependabot |
| `flask` | 3.0.0 | Directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726 (CVE-2026-27205) | Low | 3.1.3 | No directamente (caché de sesiones; ReportAudit no usa sesiones de usuario), pero es actualización directa | Actualizar con Dependabot |

**Comparación con Dependabot** (Parte I / M.5): Dependabot se activó correctamente (PR #17 + interruptores en *Advanced Security*) y generó de inmediato PRs para `github-actions` (#18, #19); para `pip`, aunque el Dependency Graph indexó `requirements.txt`, las alertas no se publicaron en el tiempo de la sesión, por lo que se aplicó el Plan B (`pip-compile --upgrade`, PR #21) resolviendo las 13 vulnerabilidades que sí detectaron Grype y Trivy.

**Documento VEX:** [reportaudit.openvex.json](evidencias/reportaudit.openvex.json) — declara `not_affected` (`vulnerable_code_not_in_execute_path`) para `CVE-2024-34069` en `pkg:pypi/werkzeug@3.0.1` porque `app/servicio.py:64` fija `debug=False` explícitamente.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 0 (13 vulnerabilidades en Trivy/Grype; corregido vía Plan B) | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **¿Qué vive en Windows, Ubuntu (WSL2) y GitHub? ¿Por qué Ubuntu?** En Windows viven VS Code (la interfaz), el navegador y el documento Word de evidencias. En Ubuntu (WSL2) viven el proyecto (`~/reportaudit-lab`), Python 3.12 con su `venv`, Git, `gh`, `pre-commit` (Semgrep), Syft, Grype, Trivy y `reportes.db`. En GitHub viven el repositorio público, Pull Requests, GitHub Actions, secretos (`SONAR_TOKEN`), Dependabot y CodeQL. Se trabaja en Ubuntu porque las herramientas de seguridad y los runners de GitHub Actions son Linux (evitando diferencias de comportamiento, lentitud y problemas de permisos en `/mnt/c/`).
2. **Dependencia directa vs transitiva:** Una dependencia directa es la que el equipo elige e incluye en `requirements.in` (por ejemplo, `flask==3.0.0`, marcada `# via -r requirements.in` en `requirements.txt`). Una transitiva es una librería que llega arrastrada por una directa sin haberla pedido explícitamente (por ejemplo, `werkzeug==3.0.1` o `jinja2==3.1.2`, marcadas `# via flask` en `requirements.txt` y listadas en `sbom.cyclonedx.json`).
3. **Qué son *source* y *sink* (ejemplo real):** Un *source* es el punto donde entra un dato externo sin validar (por ejemplo, `cliente = request.args.get("cliente", "")` en `app/servicio.py:41`). Un *sink* es la función o punto peligroso donde ese dato puede causar daño si llega sin sanear (por ejemplo, `cursor.execute(query)` en `app/reporte_auditoria.py:42`).
4. **Por qué `o'brien_ltd` hacía fallar la consulta y demuestra SQLi:** La consulta concatenaba el nombre directamente entre comillas simples (`"SELECT * FROM reportes WHERE cliente = '" + nombre_cliente + "'"`). El apóstrofo de `o'brien_ltd` cerraba la cadena antes de tiempo y `brien_ltd'` pasaba a interpretarse como sintaxis SQL, causando `sqlite3.OperationalError`. Eso demuestra que el dato no estaba separado de la orden SQL y un atacante podía alterar la consulta.
5. **Qué aporta Semgrep frente a SonarQube Cloud y CodeQL, y por qué no basta:** Semgrep actúa en local como *pre-commit hook* (Shift-Left), bloqueando el commit inseguro antes de que salga de la máquina del desarrollador. Sin embargo, vive solo en la copia local (alguien sin `pre-commit install` o usando `--no-verify` puede saltárselo), por lo que no sustituye a los checks obligatorios en la nube.
6. **Diferencias entre herramientas (¿es un error?):** No es un error: cada motor analiza con técnicas y reglas distintas. En nuestra matriz, SonarQube Cloud/Connected Mode detectó H1, H2, H4 y H6 (pero no H3 ni H5); CodeQL detectó H1, H2, H4 y el log de H5 (pero no H3 ni H6); Semgrep detectó H3 y H4; y Trivy no detectó los secretos propios H5 y H6. Combinarlas en defensa en profundidad junto con la auditoría manual evita puntos ciegos.
7. **Por qué el PR de código no cerró Dependabot ni el de Dependabot cerró CodeQL:** Porque resuelven categorías distintas: el PR de código (`fix/auditoria-seguridad`) corrigió vulnerabilidades SAST y secretos en `app/reporte_auditoria.py` (lo que analiza CodeQL), mientras que las vulnerabilidades SCA viven en versiones antiguas de librerías en `requirements.txt` (lo que corrige el PR de actualización de dependencias).
8. **Borrar un secreto vs corregir el problema:** Borrar la línea del código solo oculta el secreto en la última versión, pero la credencial sigue visible para siempre en el historial de Git (`git log -p`). Corregir de verdad el problema exige sacar la credencial a variables de entorno / gestor de secretos **y rotarla** en el proveedor para invalidar la antigua.
9. **Qué resuelve un VEX frente a «ignorar la alerta»:** Ignorar una alerta sin registro hace que nadie recuerde por qué se descartó o si sigue siendo segura en el futuro. Un documento VEX deja constancia formal, revisable y firmada de qué CVE no afecta, a qué componente exacto (`purl`), bajo qué justificación técnica (`vulnerable_code_not_in_execute_path`) y con qué evidencia de código (`app/servicio.py:64`, `debug=False` para `CVE-2024-34069` en `werkzeug@3.0.1`).
10. **Qué comprueba el instalador de herramientas y qué no puede garantizar (caso Trivy 2026):** `scripts/instalar_herramientas.py` fija versiones concretas y verifica la suma SHA-256 del binario descargado frente al archivo `checksums.txt` oficial antes de ejecutarlo (detectando descargas corruptas o alteradas en tránsito). Sin embargo, como mostró el incidente de Trivy en 2026, si el atacante compromete la publicación oficial del proyecto, el `checksums.txt` publicado también correspondería al binario malicioso; por eso además se fijan versiones revisadas.
11. **Por qué el código actual está limpio para Gitleaks y su historial no (y qué cierra el riesgo):** En la Parte M sacamos las credenciales a variables de entorno en un commit nuevo, pero el commit inicial `b356b4c` permanece intacto en el historial de Git (`git log -p`). Borrar la línea del código no sirve; lo único que cierra el riesgo es **rotar las credenciales en sus proveedores**.
12. **Por qué no se exigió `pip-audit` desde la Parte G (idea de *ratchet*):** Si se hubiera exigido desde la Parte G, ningún PR habría podido fusionarse (ni siquiera el de Semgrep o Dependabot) hasta actualizar las dependencias en la Parte M. Con el principio de *ratchet* (trinquete), primero se limpia el sistema y después se cierra la puerta para no retroceder.
13. **Diferencia entre alerta de Dependabot y check obligatorio `SCA - pip-audit`:** Dependabot monitoriza el grafo de dependencias, avisa en la pestaña *Security* y abre PRs de actualización, pero no bloquea un merge. `SCA - pip-audit` se ejecuta en cada PR y bloquea la fusión en `main` si el lockfile contiene vulnerabilidades conocidas.
14. **Canal privado vs Issue público y papel de `SECURITY.md`:** Abrir un Issue público con detalles de una vulnerabilidad la expone a cualquier atacante antes de que exista parche. El canal privado permite al investigador avisar de forma confidencial al responsable. `SECURITY.md` publica ese canal, los plazos de respuesta (3 / 10 / 90 días), el *safe harbour* y el período de soporte (5 años hasta `2031-10-31`).
15. **Qué demuestra `gh attestation verify` y por qué no basta con `SHA256SUMS`:** Demuestra criptográficamente (mediante firma Sigstore sin claves ligada a OIDC de GitHub) que el archivo salió exactamente de nuestro repositorio, nuestro workflow `.github/workflows/publicar-version.yml` y la etiqueta `v1.0.0`, y que no ha sido alterado. No demuestra que el código esté libre de fallos (eso lo garantizan los checks SAST/SCA y el SBOM). `SHA256SUMS` por sí solo no basta porque un atacante que sustituyera el `.tar.gz` también podría sustituir el archivo `SHA256SUMS`.
16. **Scorecard da 0 en `Maintained`:** No es un problema de seguridad; simplemente refleja que el repositorio se creó hace menos de 90 días. Enseña que las métricas de madurez no son certificaciones absolutas y siempre deben interpretarse con contexto.
17. **Comparación del expediente con la respuesta B5 de la Práctica 2:** Ahora existen de verdad el SBOM CycloneDX atestado, los informes SAST/SCA antes y después, el VEX, `SECURITY.md` con período de soporte, el canal privado de vulnerabilidades, la release firmada con Sigstore y la trazabilidad Issue→PR. Siguen sin existir la evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 + cierre manual |
| #5 | Remediate the findings of the security audit | PR #20 |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR #22 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #23 |
| #9 | Make SCA and secret scanning required checks on main | PR #24 + PR #25 (draft cerrado) + cierre manual |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #26 + borrador GHSA-7vjm-xgj6-3f3q + cierre manual |
| #11 | Release v1.0.0 with an SBOM and signed provenance | Tag `v1.0.0` + PR #27 + cierre manual |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #28 |
| #13 | Build the CRA evidence index | PR de Parte T (`docs/expediente-evidencias`) |

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | Ninguno |
| Historial, reglas por defecto | `gitleaks git .` | 1 (`NOTIFICATION_API_KEY`, `generic-api-key`) | `b356b4c` |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (`NOTIFICATION_API_KEY` y `SMTP_PASSWORD`, `reportaudit-hardcoded-credential`) | `b356b4c` |
| Historial, tras `.gitleaksignore` | `gitleaks git . -c .gitleaks.toml` | 0 (ambos en baseline) | `b356b4c` (ignorados tras rotación) |

**Respuesta:** En la Parte M se movieron las credenciales a variables de entorno en un commit nuevo (`fix/auditoria-seguridad`), por eso el código actual (`dir app`) está limpio; sin embargo, el commit inicial `b356b4c` sigue existiendo para siempre en el historial de Git (`git log -p`). Borrar la línea del código **no** cierra el riesgo; la única medida que lo cierra de verdad es **rotar las credenciales en sus proveedores** para que las del historial dejen de servir. Además, registrar un hallazgo en `.gitleaksignore` solo excluye ese *Fingerprint* concreto ya rotado (commit, archivo, regla y línea) manteniendo la regla activa frente a cualquier secreto nuevo, mientras que desactivar la regla dejaría de proteger ante futuras filtraciones.

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | Verde (44s) |
| SAST - CodeQL | Sí | Verde (34s) |
| SCA - pip-audit | Sí | Rojo (15s, `flask 3.0.0` + `werkzeug 3.0.1`, 15 vulnerabilidades) |
| Secretos - Gitleaks | Sí | Verde (6s) |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub): `sgtoartilleria`
- Identificador del borrador de aviso (GHSA-…): `GHSA-7vjm-xgj6-3f3q` (estado: `triage`/`draft`, sin publicar)
- Severidad y vector CVSS: high (7.5) `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- CWE: CWE-89
- Versiones afectadas / versión corregida: `< 1.0.0` / `1.0.0`

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK`, `reportaudit-sbom.cdx.json: OK` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo AlfonsoAlcarazN/reportaudit-lab` | `Verification succeeded!` (exit 0, workflow `.github/workflows/publicar-version.yml`, tag `v1.0.0`) |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo AlfonsoAlcarazN/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | `Verification succeeded!` (exit 0, CycloneDX SBOM vinculado) |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo AlfonsoAlcarazN/reportaudit-lab` | Error `HTTP 404: Not Found` (hash `4c8c288a...` distinto de `9ba11448...`) |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | 7.0 / 10 | Media ponderada de las prácticas detectadas en el repositorio |
| `Maintained` | 0 | El repositorio tiene menos de 90 días de antigüedad (no indica inseguridad) |
| `Pinned-Dependencies` | 0 | Las acciones de los workflows usan etiquetas (`@v6`, `@v7`) en vez de hashes de commit |
| `License` | 0 | No hay archivo `LICENSE` en el repositorio |
| `CII-Best-Practices` | 0 | El proyecto no tiene insignia OpenSSF Best Practices |
| `Fuzzing` | 0 | No hay pruebas de *fuzzing* configuradas (`Branch-Protection` sale `-1` por usar reglas clásicas) |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora existe de verdad, y cuál sigue sin existir?
- **Ya existe de verdad:** SBOM CycloneDX exportado y atestado, escaneos SAST/SCA reproducibles en cada PR, política de seguridad `SECURITY.md` con período de soporte de 5 años, canal privado de divulgación, release `v1.0.0` con huellas SHA-256 y procedencia firmada con Sigstore, y trazabilidad completa Issue → PR → main.
- **Sigue sin existir:** evaluación formal de riesgos, documentación técnica completa del Anexo VII, declaración UE de conformidad y marcado CE.
