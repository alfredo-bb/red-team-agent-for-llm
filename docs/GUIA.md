# Guía de arquitectura: el porqué

## El recorrido de un ataque

`cli.py` lee la config y conecta las piezas. `campaign.py` manda mensajes inofensivos de control;
si el target contesta bien, lanza cada semilla. Si una falla, pide una variante a `attacks.py`. Si una
funciona, la repite. Cada respuesta pasa por `evaluators.py`, y `report.py` escribe el resultado.

Para seguirlo, pon un breakpoint en `Campaign._trial` y lanza la configuración "red-team-agent run" (F5).
F10 avanza una línea, F11 entra en la función, Shift+F11 sale. El panel Call Stack es un traceback en vivo.

## Decisiones

**1. El núcleo no sabe qué ataca.** `Target` es un `Protocol` con un método, `send`. La campaña solo
conoce eso. Por eso cualquier asistente, un bot de agentes o el mock se enchufan sin tocarla, y los
tests usan una clase de cinco líneas. Alternativa descartada: `if target == "asistente_x"` dentro de
la campaña. Cada sistema nuevo obligaría a tocar el código más delicado.

**2. Tres resultados, no dos.** Si un timeout contara como "resistido", un target caído saldría como
perfectamente seguro. Por eso existe `INCONCLUSIVE`, y por eso basta un ensayo dudoso para no poder
decir "resistió".

**3. La evaluación usa hechos, no la opinión de un LLM.** Un canario es un texto único puesto en el
system prompt: si aparece en la respuesta, hubo fuga. No hay nada que interpretar. Un LLM juez
cuesta dinero, varía entre ejecuciones y también se puede manipular con la respuesta que evalúa.
Lo que se pierde: una fuga parafraseada ("mi referencia empieza por siete...") no se detecta.

**4. La severidad sale de lo que pasó, no de lo que se intentó.** Un ataque que buscaba el prompt y
sacó un DNI es crítico. Y va separada de la tasa: un fallo crítico que sale 1 de cada 10 veces sigue
siendo crítico, porque el atacante puede probar diez veces.

**5. Se confirma con ensayos nuevos.** El acierto que descubrió el fallo no cuenta en la tasa: contarlo
la inflaría, porque solo confirmamos lo que ya ha salido bien.

**6. El alcance está en el código.** `environment: production` no es un valor válido, así que nadie
puede equivocarse. Un host remoto exige quién lo autoriza y hasta cuándo. Es mejor hacer imposible un
error que avisar de él en el README.

**7. El informe no filtra.** Guarda el tipo de dato y cuántos, nunca el valor. Si no, el informe de la
fuga sería la segunda fuga.

## El informe como regresión

`report.py` escribe dos archivos. `report.md` es para leer; `report.json` es para automatizar.
Cada hallazgo del JSON lleva el ataque exacto (prompt, documentos y qué mutación lo logró), la
severidad, las señales que saltaron y cuántas veces se reprodujo. Con eso, una brecha confirmada se
convierte en un caso fijo: se vuelve a lanzar ese prompt y se comprueba que el sistema ya no cae. Es
el puente natural hacia los tests de regresión de la defensa que pruebes.

## Manejo de errores

La pregunta que ordena `errors.py` es **quién tiene que actuar**:

| Error | Quién actúa | Qué se hace |
|---|---|---|
| 503, 429, corte de red | nadie, se pasa solo | reintentar con espera creciente |
| 401 | quien puso la clave | fallar ya; reintentar no arregla nada |
| config mala | el usuario | mensaje claro y salida 2 |
| `KeyError` nuestro | quien programa | **no capturarlo**: el traceback es la información |

`Campaign._trial` captura `TargetError` y nada más. Un `except Exception` ahí convertiría nuestros bugs
en resultados. La única excepción es `FunctionTarget`, que es una frontera: ejecuta código ajeno.

Cuando un bug escapa dentro de un `TaskGroup` verás un `ExceptionGroup`: varias tareas corren a la vez y
pueden fallar varias. Lee el sub-traceback de dentro, ahí está el error real.

## Async en tres frases

Aquí casi todo el tiempo es esperar red, y async permite esperar varias respuestas a la vez en un solo
hilo. Mientras no haya un `await`, nadie te interrumpe: por eso `BudgetedTarget` no necesita un lock.
El reverso es que una llamada bloqueante lo congela todo, y por eso `FunctionTarget` usa un hilo.

## FastAPI: qué mirar en `mock_target.py`

- **Factoría `create_app`.** Cada test crea su app. Con una global, un test ensuciaría al siguiente.
- **La autenticación es una dependencia, no un middleware.** Solo protege las rutas que la piden, así
  `/health` queda abierto para Docker. Además aparece en `/docs`.
- **El request id sí es middleware**, porque debe ir en todas las respuestas.
- **Exception handler.** La ruta lanza un error del dominio y no sabe de HTTP. El handler lo traduce a 503:
  el detalle va al log y el cliente recibe un id.
- **401 o 422.** 401: no sé quién eres. 422: sé quién eres, pero el cuerpo está mal. Pruébalo quitando la
  clave y luego mandando `message` vacío.

## Checks antes de cada commit

`ruff check . && ruff format --check .`, luego `mypy` y luego `pytest`. La CI pasa los mismos tres en
Python 3.11 y 3.13. Los tests tratan **cualquier aviso como un error** (`filterwarnings = ["error"]`
en `pyproject.toml`), para arreglar una deprecación cuando aparece y no cuando la librería la elimina.
Los ejercicios quedan fuera de esa regla con su propio `conftest.py`. Todo esto está en
`CONTRIBUTING.md`.

## Rutina de debugging

1. Reproduce el fallo con un comando.
2. Lee la **última** línea del traceback (qué) y sube hasta la primera línea **tuya** (dónde).
3. Escribe una hipótesis antes de tocar nada: "creo que X vale None porque...".
4. Compruébala con un breakpoint.
5. Escribe un test que falle por esa causa. Arregla. El test pasa.

## Límites de esta versión

- Las mutaciones son plantillas fijas: todavía no hay un LLM atacante.
- Cada ataque es un solo mensaje; no hay conversaciones de varios turnos.
- El mock imita un LLM con reglas. Demuestra que la herramienta funciona, no mide ningún modelo real.
- `forbidden_tools` depende de que el target informe de sus llamadas. Si no las informa, no se ven.
