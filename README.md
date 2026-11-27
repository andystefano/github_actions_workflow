# Escáner de CVEs

Este repositorio corre un escaneo diario de los repos activos de [Paykucl](https://github.com/Paykucl). El workflow, los scripts y el estado viven aquí. No se instala nada en los demás repositorios: el job clona, escanea y abre los issues en el repo afectado.

Con `OWNER_TYPE=user` el mismo workflow escanea una cuenta personal. El camino de organización queda igual cuando esa variable es `org` o no está definida.

## Qué detecta

1. **[osv-scanner](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/)** sobre manifiestos y lockfiles (npm, pip, Maven, Go, PHP, Ruby, Rust, .NET y el resto de ecosistemas que el binario reconozca). No hace falta declarar el ecosistema.
2. **Trivy** en el filesystem (dependencias, Dockerfiles e IaC) y sobre las imágenes base públicas de cada `FROM`.
3. **Dependabot** de la organización, para cruzar y confirmar. Si la API no está disponible, la corrida sigue. En una cuenta personal las alertas se piden por repo.
4. **Grype** para lo que no es un paquete del repo (nginx, PostgreSQL, Redis, etc.). `config/technologies.yml` se convierte en un CycloneDX con CPE y Grype lo compara contra su base local. No hay token de OpenCVE: Trivy no es fiable con un SBOM generado por otra herramienta ([documentación](https://www.trivy.dev/docs/latest/guide/target/sbom/)).

El EPSS, si FIRST responde, se agrega al issue. Si no, el campo queda vacío. La severidad del label sale del CVSS de la fuente, no de Claude.

## Issues y Project

La clave de un hallazgo es `repo + CVE (o GHSA) + paquete`. Cada issue lleva al final:

```html
<!-- cve-scanner:key=repo/CVE-YYYY-NNNN/paquete -->
```

- Nuevo y todavía vulnerable: issue abierto y Status en la **primera opción** del campo Status del Project `cve`.
- Detectado y ya corregido: se crea, se comenta la evidencia, se cierra y el Status queda en `Done`.
- Estaba abierto y el paquete subió al fix, o desapareció: comentario con la versión anterior y la nueva, se cierra y pasa a `Done`.
- Sin cambios: no se vuelve a llamar a Claude ni se escribe el issue.

`state.json` de la rama `cve-state` guarda versión, severidad, hash y número de issue. No guarda secretos.

## 1. GitHub App

En la organización: **Settings → Developer settings → GitHub Apps → New GitHub App**.

- Webhook: desactivado.
- Permisos de repositorio: Contents **Read**, Issues **Read and write**, Dependabot alerts **Read**, Metadata **Read**.
- Permiso de organización: Projects **Read and write**. Hace falta para el Project v2. El `GITHUB_TOKEN` del workflow no se usa para eso.
- Solo instalable en esta organización.

Después de crearla, anota el **App ID** y genera una **private key** (el PEM). Instálala en Paykucl sobre **todos** los repositorios. El discover solo ve los repos de la instalación y, además, salta archivados, forks, el topic `cve-ignore` y la lista de `config/ignored_repos.txt`.

## 2. Project `cve`

En la organización: **Projects → New project → Bug tracker**. El nombre tiene que ser `cve`. El número sale de la URL:

`https://github.com/orgs/Paykucl/projects/N`

El workflow lee las opciones del campo Status por GraphQL. La de triage es la primera. La de resuelto es la que se llama `Done`.

## 3. Secrets y variables

En este repositorio, **Settings → Secrets and variables → Actions**.

Secrets:

| Nombre | Uso |
|---|---|
| `APP_ID` | ID de la GitHub App |
| `APP_PRIVATE_KEY` | PEM completo de la private key |
| `ANTHROPIC_API_KEY` | API de Claude |

Variables:

| Nombre | Valor |
|---|---|
| `ORG_NAME` | `Paykucl`. Se usa si `OWNER` no está definida |
| `OWNER` | usuario de GitHub o nombre de org. Si falta, usa `ORG_NAME` y, si también falta, `Paykucl` |
| `OWNER_TYPE` | `user` o `org`. Por defecto `org` |
| `REPOS` | opcional. Lista separada por comas. El cron y un dispatch con `repos` vacío usan esta lista |
| `PROJECT_NUMBER` | el `N` del Project |
| `CLAUDE_MODEL` | opcional; por defecto `claude-sonnet-5-5` |

En **Settings → Actions → General → Workflow permissions**, elige **Read and write permissions**. Sin eso el job no puede publicar `state.json` en `cve-state`.

## 4. Rama `cve-state` y protección

La rama por defecto se protege con pull request. `cve-state` no: el workflow hace push directo con `github-actions[bot]` y solo toca `state.json`.

La primera corrida crea `cve-state` si no existe. Ahí queda el estado vivo. El `state.json` de la rama por defecto es solo la semilla vacía.

## 5. Tecnologías que no están en un lockfile

Edita `config/technologies.yml` cuando un repo use nginx, PostgreSQL, Redis u otra pieza que no aparezca como dependencia:

```yaml
repos:
  nombre-del-repo:
    components:
      - vendor: nginx
        product: nginx
        version: "1.24.0"
```

Si omites `cpe`, se arma `cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*`.

## 6. Primera corrida

Actions → **Escaneo de CVEs** → **Run workflow**.

- `dry_run`: true
- `min_severity`: high
- `repos`: vacío para toda la instalación (o la variable `REPOS`), o una lista `repo-a,repo-b` para probar

En dry-run no se llama a Claude, no se crean labels ni issues, no se mueve el Project y no se hace commit. El resumen del job dice lo que se habría hecho.

El cron es `0 11 * * *` (08:00 en Chile, horario de invierno) y en esa corrida `dry_run` es false. También se puede lanzar a mano cuando haga falta, con o sin dry-run.

`max_issues_per_repo` (20 por defecto) limita solo las creaciones nuevas de esa corrida. Los cierres no consumen cupo.

## Prueba en una cuenta personal

La GitHub App se crea en la cuenta personal (**Settings → Developer settings → GitHub Apps**), no en Paykucl. Webhook desactivado.

- Permisos de repositorio: Contents **Read**, Issues **Read and write**, Dependabot alerts **Read**, Metadata **Read**.
- Permiso de cuenta: Projects **Read and write**. No hace falta ningún permiso de organización.
- Instalar la App solo en `safa` y `viveSenal`.
- Crear un Project v2 del usuario con el template Bug tracker, nombre `cve`. El número es el de `https://github.com/users/andystefano/projects/N`.
- Secrets del repo donde vive el workflow: `APP_ID`, `APP_PRIVATE_KEY`, `ANTHROPIC_API_KEY`.
- Variables: `OWNER=andystefano`, `OWNER_TYPE=user`, `REPOS=safa,viveSenal`, `PROJECT_NUMBER=<N>`. `ORG_NAME` no se usa en este modo.
- **Actions → General → Workflow permissions → Read and write**, para poder pushear `cve-state`.

`REPOS` es la lista de cada corrida. El cron y **Run workflow** con el campo `repos` vacío escanean `safa` y `viveSenal`. No hay que escribirlos en el formulario.

Primera corrida manual: `dry_run=true`, `min_severity=low`, `repos` vacío.

En este modo no se aplica `config/ignored_repos.txt`. Siguen fuera los archivados, los forks y el topic `cve-ignore`. Dependabot se pide con `GET /repos/andystefano/<repo>/dependabot/alerts`. Si un repo responde 403 o 404, queda un aviso y el escaneo sigue. El Project se busca con `user(login: "andystefano")`.

## Desarrollo

```bash
pip install -r requirements-dev.txt
pytest
```

Python 3.12. Los tests cubren la comparación de versiones, la deduplicación, el label de severidad, la opción de Status, el JSON de Claude y los dos tipos de owner, con las APIs simuladas.

CI corre `pytest` y [gitleaks](https://github.com/gitleaks/gitleaks). No commitees `.env`, PEM ni tokens: todo entra por Secrets.
