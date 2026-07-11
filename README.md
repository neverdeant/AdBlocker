# AdBlocker — Bloqueador de anuncios para Android (VPN local + filtrado DNS)

## Arquitectura

- **`AdBlockVpnService`** (`VpnService`): crea una interfaz VPN local (10.0.0.2)
  que captura todo el tráfico IPv4 del dispositivo, sin necesidad de root.
- **`DnsPacketParser`**: parsea paquetes IPv4/UDP/DNS crudos, extrae el dominio
  consultado, y construye respuestas de bloqueo (0.0.0.0) cuando corresponde.
- **`DnsForwarder`**: reenvía las consultas permitidas a Cloudflare (1.1.1.1)
  usando un socket "protegido" (`VpnService.protect()`), evitando loops.
- **`BlocklistManager`**: mantiene el set de dominios bloqueados en memoria
  (`ConcurrentHashMap`) para lookups O(1) en el hot path de paquetes, respaldado
  por Room para persistencia.
- **`BlocklistUpdateWorker`** (WorkManager): descarga diariamente (solo en
  Wi-Fi) la lista completa de StevenBlack/hosts (~180k dominios de ads/tracking).
- **`MainActivity`**: UI para activar/desactivar el bloqueo y ver estadísticas
  (dominios bloqueados hoy, tamaño de la lista).

## Por qué no vamos a Google Play

Google Play prohíbe, desde noviembre 2022, apps cuya función principal sea
bloquear anuncios a nivel de sistema usando `VpnService` (por eso AdGuard
fue removido de la Store y Blokada tuvo que rehacer su producto con
filtrado en la nube). Esta app cae exactamente en esa categoría prohibida,
así que la distribuimos por fuera: APK directo / GitHub Releases / F-Droid.

## Firma del release y distribución

El release se firma automáticamente en GitHub Actions usando un keystore
guardado como **secret** del repositorio (nunca se commitea al código).

### Configurar los secrets (una sola vez)

En tu repo de GitHub → Settings → Secrets and variables → Actions → New
repository secret, agregá estos 4 secrets (los valores te los paso por
separado, junto con el archivo `.keystore`):

- `KEYSTORE_BASE64` — el contenido del archivo `adblocker-release.keystore.b64`
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS`
- `KEY_PASSWORD`

### Guardá el keystore original en un lugar seguro

El archivo `adblocker-release.keystore` es la identidad de firma de la app.
**Guardalo con backup** (Google Drive, etc.) — si lo perdés, no vas a poder
publicar actualizaciones de la app con la misma firma nunca más (los
usuarios tendrían que desinstalar y reinstalar desde cero para actualizar).

### Descargar e instalar el APK firmado

1. Cada push a `main` dispara el workflow de GitHub Actions
2. Actions → la ejecución más reciente → Artifacts → `AdBlocker-release-apk`
3. Descomprimir, instalar `app-release.apk` en el celular
4. Para compartirlo con otros usuarios: subilo a una "Release" de GitHub
   (Releases → Draft a new release → adjuntar el APK) para tener un link
   estable de descarga

## Cómo compilar

1. Abrí la carpeta `AdBlocker/` en Android Studio (Hedgehog o superior).
2. Dejá que Gradle sincronice (descargará las dependencias).
3. Conectá un dispositivo Android (o usá un emulador con Google APIs) y ejecutá `Run`.
4. Al activar el switch por primera vez, Android pedirá confirmación para
   establecer la VPN — es el diálogo estándar del sistema, no hay forma de saltarlo
   (por diseño de seguridad de Android).

## Reenvío de tráfico no-DNS (`TrafficForwarder`)

Para que la VPN no rompa la navegación normal, el tráfico que no es una
consulta DNS (TCP normal — HTTP/HTTPS — y UDP no-DNS como QUIC o STUN) se
delega a `TrafficForwarder`, que implementa un NAT en espacio de usuario:

- **`vpn/net/IpV4Header.kt`, `TcpHeader.kt`, `UdpHeader.kt`**: parseo de
  cabeceras crudas leídas de la interfaz VPN.
- **`vpn/net/PacketBuilder.kt`**: arma paquetes IPv4/TCP y IPv4/UDP de
  respuesta con checksum correcto (incluyendo el pseudo-header de TCP/UDP
  según RFC 793/768).
- **`vpn/net/Tcb.kt`**: Transmission Control Block — estado de cada conexión
  TCP activa (secuencias, ack, estado SYN_SENT/ESTABLISHED/etc.).
- **`vpn/TrafficForwarder.kt`**: corre en su propio hilo con un `Selector`
  NIO. Por cada `SYN` nuevo abre un `SocketChannel` real hacia el destino
  (protegido con `VpnService.protect()` para que ese tráfico no vuelva a
  entrar al túnel), traduce el handshake TCP, y relaya datos en ambas
  direcciones. Para UDP no-DNS mantiene sesiones NAT con `DatagramChannel`
  y limpieza por inactividad (60s).
- **`AdBlockVpnService`** centraliza todas las escrituras a la interfaz VPN
  (`writeToDevice`, sincronizado) porque ahora hay dos hilos escribiendo:
  el loop principal (DNS) y el hilo del Selector (`TrafficForwarder`).

## Limitaciones conocidas (documentadas, no bloqueantes para uso normal)

- **Sin retransmisión ni ventana deslizante real.** Es un stack TCP
  simplificado: asume que los segmentos llegan en orden y no reenvía
  paquetes perdidos. Suficiente para navegación/apps normales en redes
  móviles razonablemente confiables; no reemplaza un stack completo tipo
  lwIP/tun2socks para condiciones de red muy inestables.
- **DNS over HTTPS/TLS (DoH/DoT):** algunas apps (Chrome, Firefox) pueden
  ignorar el DNS del sistema y usar DoH directo a Google/Cloudflare, lo que
  se saltea el bloqueo por DNS. Para cubrir ese caso se puede bloquear por
  IP los endpoints conocidos de DoH, o inspeccionar el SNI de la primera
  conexión TLS (el `ClientHello` viaja sin cifrar y contiene el dominio).
- **Checksum UDP:** lo dejamos en 0 en las respuestas (válido en IPv4, es
  opcional), lo cual simplifica el código sin afectar la mayoría de redes.
- **Cierre de conexión TCP simplificado:** al recibir `FIN` del cliente,
  cerramos ambos lados de inmediato en vez de completar el cierre en 4 pasos
  completo (`FIN`→`ACK`→`FIN`→`ACK`). Funciona bien en la práctica pero no
  es un cierre TCP 100% conforme al RFC.

## Próximos pasos sugeridos

1. Probar en dispositivo real y verificar bloqueo con apps reales (YouTube,
   juegos con ads, navegador) y que la navegación normal siga funcionando.
2. Añadir pantalla de "excepciones" (whitelist de apps o dominios).
3. Añadir soporte para importar blocklists custom (URL o archivo).
4. Firmar el APK y considerar generar un `.aab` para Play Store — ojo que
   Play Store tiene políticas específicas para apps de bloqueo de anuncios
   vía VPN, conviene revisarlas antes de publicar.
