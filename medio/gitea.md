# Gitea

**Dificultad:** Medio

### Reconocimiento

#### 1. Comprobar que el objetivo está activo

La primera prueba fue un `ping` a `172.17.0.2`. Se recibió respuesta, con TTL 64 y sin pérdida de paquetes. Esto confirmó conectividad con el objetivo en la red del laboratorio. El TTL, por sí solo, no identifica de forma concluyente el sistema operativo, pero es coherente con un host Linux en una red local.

#### 2. Escaneo completo de puertos

Se hizo un escaneo SYN de todos los puertos TCP con Nmap (`-p- -sS --open --min-rate 1000 -n -Pn`). La salida mostró solo tres puertos abiertos:

| Puerto     | Servicio inicial                         | Interpretación inicial                                                                                                                     |
| ---------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `22/tcp`   | `ssh`                                    | Posible acceso remoto por SSH.                                                                                                             |
| `80/tcp`   | `http`                                   | Servidor web, útil para enumeración y contenido del sitio.                                                                                 |
| `3000/tcp` | Nmap lo etiquetó inicialmente como `ppp` | La etiqueta de puerto es una asociación por número, no una identificación fiable del servicio. Debía verificarse con detección de versión. |

Los restantes 65 532 puertos TCP aparecieron cerrados. El escaneo de puertos permitió acotar la superficie de ataque a SSH y dos servicios web.

#### 3. Detección de servicios y versiones

A continuación, se ejecutó detección de versiones y scripts por defecto sobre los puertos encontrados (`-p22,80,3000 -sVC`). Los resultados fueron:

* **22/tcp:** OpenSSH `9.6p1` en Ubuntu. Nmap también obtuvo claves de host ECDSA y ED25519. Esto confirma SSH, pero no proporciona credenciales.
* **80/tcp:** Apache `2.4.58` sobre Ubuntu. El título es `DaCapoDocs`; los métodos detectados fueron `GET`, `HEAD`, `POST` y `OPTIONS`.
* **3000/tcp:** servidor HTTP Go, con página de Gitea. Nmap no consiguió asociar una versión al servicio en ese puerto: el mensaje “service unrecognized” solo indica que el fingerprint no coincidió con una firma conocida; no contradice que la aplicación sea Gitea.

El HTML de Gitea incluía un manifiesto con la URL `admin.s3cr3tdir.dev.gitea.dl`. Esa pista sugiere un nombre virtual configurado para el servicio. Añadir el nombre al archivo local `/etc/hosts` permite resolverlo.

#### 4. Revisar el repositorio público `designer/mysql`

Al navegar por Gitea usando el nombre virtual indicado en el manifiesto, se encontró el repositorio `designer/mysql`. En su rama `main` estaba publicado el archivo `mysql_composer.xml`, accesible en:

```
http://admin.s3cr3tdir.dev.gitea.dl/designer/mysql/src/branch/main/mysql_composer.xml
```

El XML contenía variables de configuración para MySQL/MariaDB:

```xml
<MYSQL_ROOT_PASSWORD>root123</MYSQL_ROOT_PASSWORD>
<MYSQL_DATABASE>gitea</MYSQL_DATABASE>
<MYSQL_USER>designer</MYSQL_USER>
<MYSQL_PASSWORD>designer123</MYSQL_PASSWORD>
```

La interpretación inicial fue que eran credenciales de configuración del contenedor: `root123` parecía ser la contraseña de root de la base de datos, mientras que `designer` y `designer123` correspondían al usuario de aplicación y su contraseña.

Las credenciales del XML se probaron como pista para SSH, pero el acceso de `designer` fue rechazado. No se confirmó que fueran válidas.

#### 5. Buscar credenciales publicadas en Gitea

En `http://gitea.dl/` se encontró `PAssAdmin123-` usado como placeholder de contraseña. Se guardó como candidato para probar más adelante; en este momento todavía no se sabía si correspondía a una cuenta real ni dónde sería válida.

#### 6. Enumeración HTTP

`whatweb` confirmó en el puerto 80 Apache `2.4.58`, Ubuntu, HTML5 y jQuery `3.6.3`. En el puerto 3000 identificó Gitea por el título, los metadatos y el texto “Powered by Gitea”; también observó las cookies `i_like_gitea` y `_csrf`.

Se consultó la API pública de versión:

```
GET /api/v1/version
{"version":"1.23.4"}
```

#### 7. Identificación de una vulnerabilidad candidata

La versión `1.23.4` era antigua respecto a la versión corregida indicada por el material del PoC encontrado durante el laboratorio. La búsqueda local de exploits también mostró varios resultados históricos de Gitea, aunque ninguno de esos resultados por sí solo demostraba aplicabilidad a esta versión.

Se revisó un PoC para una vulnerabilidad de la API `diffpatch`, identificado en el laboratorio como **CVE-2026-60004**. Según la descripción del PoC, la condición necesaria es contar con una cuenta autenticada que pueda escribir en un repositorio. Por ello, se probó primero la creación de una cuenta y un repositorio propios, en lugar de asumir que la versión bastaba para confirmar la vulnerabilidad.

### Explotación

#### 1. Preparar la cuenta autenticada y comprobar la API

El PoC usó el formulario de registro para crear `pocuser` y luego validó las credenciales mediante `/api/v1/user`. La respuesta confirmó la sesión como `pocuser`. La primera línea del primer intento mostró `HTTP 401` al consultar la versión con autenticación antes de registrar la cuenta; tras el registro, la autenticación y la consulta funcionaron. Ese 401 inicial no era un fallo del servicio: se produjo porque todavía no había sesión válida.

#### 2. Primer intento: parámetro obligatorio ausente

Se creó un repositorio privado con inicialización automática y se envió dos veces un parche que añadía `hooks/post-index-change`. Ambas respuestas fueron HTTP 422 con el mensaje `[SHA]: Required`.

La respuesta concreta sirvió para diagnosticar el formato esperado por el endpoint: el JSON tenía que incluir un campo `sha`. La primera ejecución, por tanto, no confirmó la explotación y no creó la rama de salida. Se modificó el script para añadir el campo requerido; no se debe interpretar la mera respuesta HTTP 422 como ejecución remota.

#### 3. Envío del parche y ejecución como `designer`

Con el campo `sha` incluido, las peticiones al endpoint `/api/v1/repos/{owner}/{repo}/diffpatch` devolvieron HTTP 201. El parche se envió dos veces, conforme al procedimiento del PoC. La lógica descrita por este aprovecha el procesamiento del parche para colocar un hook Git en el repositorio temporal y provocar su ejecución al aplicar el segundo parche.

El PoC recuperó la salida como una referencia/archivo del repositorio y mostró:

```
uid=1001(designer) gid=1001(designer) groups=1001(designer)
Linux ... x86_64 GNU/Linux
```

Esto demuestra ejecución de comandos con la identidad del servicio Gitea, `designer`, no como root. La API no entregó directamente una terminal: la salida se almacenó en el repositorio para consultarla posteriormente.

#### 4. Obtener una shell interactiva

Para trabajar con más comodidad se volvió a usar la ejecución de comandos del hook para iniciar una shell inversa hacia la máquina atacante, donde se había preparado un listener en el puerto `4444`. El `ps aux` recogido después muestra el proceso `bash -i` y sus procesos auxiliares ejecutándose como `designer`, coherente con la salida inicial de `id`.

La shell permitió enumerar el sistema como `designer`. En `/home/designer/user.txt` se encontró la flag de usuario. Se comprobó además que `designer` tenía shell `/bin/bash`, pero no podía usar `sudo`; `sudo -l` devolvió que el usuario no tenía permisos sudo. Por tanto, la escalada no iba a venir de una regla sudo concedida a esa cuenta.

#### 5. Acceso a la base de datos de Gitea y análisis de hashes

Ya con ejecución como `designer`, se localizó la base de datos en:

```
/home/designer/gitea/data/gitea.db
```

El archivo era legible por `designer` (2 105 344 bytes). Para transferirlo al host atacante, se arrancó temporalmente `python3 -m http.server 8000` desde el directorio de datos y se descargó desde el atacante con `wget`. El registro del servidor confirma la petición `GET /gitea.db`. El puerto 8000 no apareció en el escaneo inicial porque el servidor HTTP se inició después de obtener acceso; no era un servicio originalmente expuesto según la captura de Nmap.

De la base de datos se extrajeron hashes de usuarios y se preparó `gitea_hashes.txt` como líneas con usuario, algoritmo, iteraciones, salt y hash codificados en Base64. `hashes.txt` se creó en formato compatible con Hashcat. El modo `10900` corresponde a PBKDF2-HMAC-SHA256. Inicialmente Hashcat rechazó el archivo porque los nombres de usuario eran campos adicionales; al ejecutarlo con la opción `--username`, pudo parsear las cuatro entradas.

La prueba inicial contra `rockyou.txt` se interrumpió antes de terminar y no recuperó contraseñas. Tras obtener ejecución en la máquina mediante la RCE, se examinó `/opt/info.txt`, que contenía 50 pares de credenciales. De allí se extrajo `SuperSecurePassword123` y se preparó `wordlist.txt` para probarla contra los hashes de Gitea. Hashcat la encontró para las cuentas `admin` y `designer`. Esto confirmó el valor visto antes como placeholder; no fue una contraseña descubierta antes de la RCE.

### Escalada de privilegios

#### 1. Enumeración de la cuenta `designer`

Se inspeccionaron el directorio personal, los procesos, los binarios SUID y los permisos sudo:

* `/home/designer/user.txt` contenía la flag de usuario.
* `sudo -l` confirmó que `designer` no tenía permisos sudo.
* `find / -perm -4000 -type f` mostró los binarios SUID estándar, sin una ruta de escalada evidente por un binario adicional.
* `ps aux` reveló un proceso importante: MariaDB (`mariadbd`) se ejecutaba como `root`.

Este último hallazgo cambió el foco de la enumeración. Un servicio de base de datos privilegiado puede ser una vía de escalada si se combinan credenciales válidas con permisos de escritura sobre sus bibliotecas o configuración; sin embargo, la cuenta SQL por sí sola no garantiza privilegios de sistema.

#### 2. Acceso a MariaDB y comprobación de permisos

Con el acceso como `designer`, se probaron las credenciales contra MariaDB. El candidato `SuperSecurePassword123` para el usuario SQL `admin` fue rechazado. Después se probó `PassAdmin123-`, que sí permitió iniciar sesión.

#### 3. Preparar e instalar una UDF

Se creó en `/tmp` el código fuente de una UDF de sistema, se compiló como biblioteca compartida y se movió a `/usr/lib/mysql/plugin/` con el nombre `lib_mysqludf_sys.so`. La compilación produjo la biblioteca sin error. En este caso el movimiento fue posible por los permisos débiles del directorio de plugins; en un sistema correctamente configurado, un usuario de servicio no debería poder modificarlo.

Al conectarse de nuevo como `admin`, se seleccionó la base `mysql` y se registró la función SQL `sys_exec` para cargar `lib_mysqludf_sys.so`:

```sql
CREATE FUNCTION sys_exec RETURNS INTEGER SONAME 'lib_mysqludf_sys.so';
```

MariaDB devolvió `Query OK`. Un segundo intento de crear la misma función respondió que ya existía, lo cual confirma que el primer registro había tenido éxito.

#### 4. Ejecutar como root y verificar

Como `mariadbd` se ejecutaba con UID 0, la función `sys_exec` ejecutaba el comando del sistema con los privilegios del proceso de MariaDB. Se pidió cambiar el modo de `/bin/bash` para activar su bit SUID. La salida posterior mostró `/bin/bash` con el bit SUID y propietario `root` (`-rwsr-xr-x`).

Finalmente, se inició Bash en modo privilegiado y se verificó la identidad:

```
bash -p
whoami
root
```

La escalada quedó completada: el acceso inicial al proceso Gitea permitió ejecutar como `designer`, y el permiso de escritura sobre el directorio de plugins de MariaDB, junto con la ejecución de MariaDB como root, permitió alcanzar privilegios de root.
