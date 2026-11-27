# panel-apps
Apps construidas por Panel Nube.

## Agente de máquina (`agente/` y `.github/workflows/agente.yml`)

`agente/agente.py` es el programa que corre en cada máquina de GitHub (solo biblioteca estándar de Python).
`agente/agente.sha256` guarda su huella; el flujo la comprueba antes de ejecutarlo. Si se cambia `agente.py`
hay que regenerar la huella (`cd agente && sha256sum agente.py > agente.sha256`).

El flujo `agente.yml`:

- Solo se lanza con `workflow_dispatch` (a mano o desde el panel). Entradas: `order_id`, `panel_url` y `tickets`.
- Solo `runs-on: ubuntu-latest`, con `contents: read` e `id-token: write` (el panel comprueba el token OIDC).
- Una ejecución = una orden. El agente reclama solo tareas de esa orden con oficios construir, probar y
  empaquetar-publicar, y sale cuando no queda ninguna.
- Las entradas llegan siempre por variables de entorno, nunca dentro de un `run`.
- Salida de red: el agente solo habla con el panel y con el servidor OIDC de GitHub. GitHub no permite cerrar el
  resto de salidas en sus máquinas alojadas sin una acción de terceros, así que esa limitación queda anotada.

### Secretos (los pone el dueño; este repo no contiene ninguno)

Solo en el **entorno `panel`** (Settings > Environments > panel, restringido a la rama `main`), nunca a nivel de repo:

| Nombre | Para qué | ¿Obligatorio? |
|---|---|---|
| `PANEL_ENROLAR` | Llave de enrolamiento de la máquina, alternativa al ticket de la entrada `tickets` | No, si el panel manda tickets |

No crear aquí tokens de Cloudflare, de Kaggle, de Claude ni la clave maestra del panel.
