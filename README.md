# PortAudit

Escáner de puertos en Python que, además de decir qué puertos están abiertos, le pone una nota de seguridad a cada uno, busca vulnerabilidades conocidas y te enseña lo que ha cambiado desde el último escaneo.

Lo he hecho a partir de lo que di en Seguridad y Alta Disponibilidad (2º ASIR), sobre todo los CVE y el CVSS, y de lo que aprendí con los sockets en mi detector ARP.

## Qué hace

- Escanea los puertos de un equipo con varios hilos, así que es rápido
- Lee el banner de cada servicio para saber qué programa y versión corre
- Le pone una nota de riesgo a cada puerto (de INFO a CRITICA), con el motivo
- Busca CVE conocidos en la base de datos oficial NVD del NIST
- Guarda cada escaneo y te dice qué ha cambiado desde la última vez
- Puede sacar un informe en HTML

No hace falta instalar nada, solo usa lo que ya trae Python.

## Requisitos

- Python 3.10 o superior
- Internet solo para la búsqueda de CVE (lo demás funciona sin conexión)

## Cómo se usa

Los comandos se ejecutan desde la carpeta del proyecto.

### Escaneo básico

Si no indico puertos, escanea los más comunes:

```
$ python3 -m portaudit scan 192.168.1.1

Puertos abiertos en 192.168.1.1:

  [BAJA    ] 22     ssh          SSH, correcto si está actualizado y no deja entrar a root. Versión detectada: OpenSSH_8.9p1
  [MEDIA   ] 80     http         HTTP sin cifrar, lo que viaje va en texto plano. Versión detectada: nginx/1.18.0
  [CRITICA ] 23     telnet       Telnet da una consola remota con todo en texto plano

Nivel de riesgo más alto: CRITICA
```

Para elegir los puertos uso `-p`, por ejemplo `-p 1-1000` o `-p 22,80,443`.

### Buscar vulnerabilidades conocidas

Con `--cve`, coge el programa y la versión del banner y los busca en la NVD:

```
$ python3 -m portaudit scan 192.168.1.1 -p 22 --cve

Posibles vulnerabilidades conocidas (CVE). Son pistas, hay que verificarlas:
  ssh OpenSSH_7.2:
    CVE-2021-28041 (CVSS 7.1, HIGH)
    CVE-2020-14145 (CVSS 5.3, MEDIUM)
```

Aviso importante: adivinar el CVE solo por el banner falla mucho. Según un estudio, el 95% de las detecciones que se basan solo en el banner son falsos positivos. Por eso PortAudit los llama posibles y hay que comprobarlos a mano. Aun así sirven para saber por dónde empezar a mirar.

### Ver qué ha cambiado

Con `--save`, guarda el escaneo y lo compara con el anterior:

```
$ python3 -m portaudit scan 192.168.1.1 --save

Cambios desde el último escaneo (2026-12-10T18:30:00):
  ABIERTO ahora: puerto 23 (antes estaba cerrado)
  CERRADO ahora: puerto 3306 (antes estaba abierto)
```

Esto es lo que diferencia a PortAudit de un escáner normal: lleva un historial, así que sabes si de un día para otro se ha abierto un puerto que no debería.

### Informe en HTML

```
$ python3 -m portaudit scan 192.168.1.1 --html informe.html
```

### Opciones

- `-p`, `--ports` para elegir los puertos (por ejemplo 22,80 o 1-1000)
- `--cve` para buscar vulnerabilidades en la NVD (necesita internet)
- `--save` para guardar el escaneo y comparar con el anterior
- `--html` para sacar un informe en HTML
- `--no-banner` para no leer el banner de los servicios
- `--timeout` segundos de espera por puerto
- `--threads` cuántos puertos probar a la vez

## Un ejemplo real

Con el escáner descubrí que mi router expone SSH y un panel sin cifrar:

![Escaneo de mi equipo y de mi router con PortAudit](img/ejemplo-escaneo.png)

Es un servidor SSH ligero, típico de routers. No es un fallo, pero es justo el tipo de cosa que la herramienta sirve para descubrir, y esa versión es de 2020, así que ya tiene sus años. El panel de administración, además, va por HTTP sin cifrar, lo que significa que lo que escriba ahí, incluida la contraseña del router, viaja en texto plano por mi red.

## Cómo funciona

1. Para cada puerto intenta abrir una conexión normal con `connect`. Si se abre, el puerto está abierto. Lo hace con varios hilos a la vez para ir rápido.
2. En los puertos abiertos lee el banner, el saludo que muchos servicios mandan al conectarte, y con unas expresiones regulares saca el programa y la versión.
3. Cada puerto tiene una regla con su nivel de riesgo y el motivo, con la idea del CVSS que di en clase.
4. Si se lo pido, busca el programa y la versión en la API de la NVD y trae los CVE que coinciden.
5. Guarda cada escaneo en un archivo JSON y compara los puertos de ahora con los del escaneo anterior.

## Limitaciones

- Adivina la versión por el banner, que no siempre es fiable, así que los CVE son una pista y no una certeza.
- Solo hace escaneo TCP con el método connect, no escaneo UDP ni medio abierto.
- La nota de riesgo va por el número de puerto, así que un servicio en un puerto raro puede salir como INFO.

## Tests

```
$ python3 -m unittest -v
```

## Aviso legal

Escanear puertos de equipos que no son tuyos y sin permiso puede ser delito. Úsalo solo en tu propia red o en máquinas para las que tengas autorización por escrito.

Hecho por SaraySL, 2º ASIR.
