# panel-apps
Apps construidas por Panel Nube.

## Agente de máquina (`agente/` y `.github/workflows/agente.yml`)

`agente/agente.py` es el programa que corre en cada máquina de GitHub (solo biblioteca estándar de Python).
`agente/agente.sha256` guarda su huella; el flujo la comprueba antes de ejecutarlo. Si se cambia `agente.py`
hay que regenerar la huella (`cd agente && sha256sum agente.py > agente.sha256`).
El protocolo con el panel está en `nube/PROTOCOLO-MAQUINAS.md` del repo `panel-nube`.

El flujo `agente.yml`:

- Solo se lanza con `workflow_dispatch` (lo hace el panel). Entradas exactas: `order_id`, `ticket`, `panel_url`
  y `duracion_max_s`.
- Solo `runs-on: ubuntu-latest`, con `contents: read` e `id-token: write` (el panel comprueba el token OIDC).
- Una ejecución = una orden = una tarea reservada. El agente reclama solo tareas de esa orden con el oficio
  `forja` (compilar, probar, publicar) y sale cuando no queda ninguna.
- La identidad es el ticket de un solo uso más el token OIDC de GitHub. El ticket se trata como público
  (las entradas de un flujo en un repo público las lee cualquiera), por eso no es un secreto.
- Las entradas llegan siempre por variables de entorno, nunca dentro de un `run`.
- Salida de red: el agente solo habla con el panel y con el servidor OIDC de GitHub. GitHub no permite cerrar el
  resto de salidas en sus máquinas alojadas sin una acción de terceros, así que esa limitación queda anotada.

### Secretos

Este flujo **no necesita ningún secreto**: el ticket llega como entrada y la identidad la da el OIDC.
El entorno `panel` (restringido a la rama `main`) se declara en el flujo pero no contiene secretos.
No crear aquí tokens de Cloudflare, de Kaggle, de Claude ni la clave maestra del panel.
