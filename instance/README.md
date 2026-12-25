# SatsPath para tu comercio

Alias de Bitcoin en tu propio dominio, como `jorge@cheritocafe.com`, en tu propio servidor.

- **Tú mandas.** Creas los alias, los usas o los compartes, y puedes recuperarlos.
- **Passkey, sin contraseñas.** La huella, la cara o el PIN de tu dispositivo.
- **Lightning con tu LNbits**, o con cualquier Lightning Address que ya tengas.
- **On-chain** con tu dirección Bitcoin, y **BOLT12** si tu wallet da ofertas.
- **Sin custodia.** Los pagos van directo a tu wallet. Aquí no hay fondos ni claves para gastarlos.

## Empezar en tu computadora

Con Node 24 o posterior, sin configurar nada:

```bash
git clone https://github.com/satspath/satspath.git
cd satspath/instance
npm ci
npm start
```

Abre `http://localhost:8353` en esa misma computadora, elige tu alias y crea tu passkey. Tu alias será `jorge@localhost`, porque la
instancia vive en tu computadora.

- **En tu red local** funciona la página de pago: ábrela desde un teléfono en el mismo Wi-Fi y paga con
  cualquier wallet. Si Windows pregunta, permite el acceso en redes privadas.
- **El panel** solo se abre en esa computadora, porque las passkeys necesitan `localhost` o HTTPS.
- **Escribir `jorge@localhost` en otra wallet no funciona.** Para eso hay que publicarla.

## Publicarla en tu dominio

Necesitas un servidor con Docker, los puertos 80 y 443 abiertos y un dominio que apunte a él.

```bash
git clone https://github.com/satspath/satspath.git
cd satspath/instance
cp .env.example .env      # escribe tu dominio
docker compose up -d
docker compose logs satspath
```

El último comando muestra un enlace. Ábrelo, elige tu alias y crea tu passkey. Quien abra ese enlace
primero controla la instancia, así que no lo compartas.

### Si ya la usabas en local

Detén primero la instancia local con `Ctrl+C` y espera a que termine: copiar `data` mientras funciona puede
dejar destinos antiguos. Copia después la carpeta al servidor, antes de arrancarlo. Con Docker, tras
`docker compose up --no-start`:

```bash
docker compose cp ./data/. satspath:/data
docker compose run --rm --user root --cap-add CHOWN --entrypoint chown satspath -R node:node /data
docker compose up -d
```

`jorge@localhost` pasa a ser `jorge@cheritocafe.com`, con los mismos destinos. Las passkeys pertenecen a la
dirección donde se crearon, así que la consola te da un enlace para crear una nueva. Vuelve a compartir los
alias que usen otras personas.

## Conectar

1. **LNbits.** Pega su dirección y la **Invoice/read key** de tu wallet. Esa clave crea facturas y no
   puede gastar. La clave de administrador se rechaza. Si LNbits está en la misma máquina, usa
   `http://host.docker.internal:5000`.
2. **On-chain.** Pega una dirección Bitcoin de tu wallet en el alias.
3. **DNS.** Si usas Cloudflare, pega un token limitado a tu dominio (Zone:Read y DNS:Edit) y los
   registros se crean solos. Con otro proveedor, el panel te da el registro TXT para copiarlo. Activa
   **DNSSEC**: sin él, las wallets rechazan el registro.

«Comprobar» revisa desde fuera la wallet, tu dominio y el DNS.

## Si tu dominio ya tiene una página web

Las wallets buscan `https://cheritocafe.com/.well-known/lnurlp/jorge`. Pon la instancia en un subdominio
(`PUBLIC_URL=https://pay.cheritocafe.com`) y reenvía solo esa ruta desde tu web:

```nginx
location /.well-known/lnurlp/ {
    proxy_pass https://pay.cheritocafe.com;
    proxy_ssl_server_name on;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_set_header Host pay.cheritocafe.com;
}
```

La ruta del archivo de certificados es la de Debian y Ubuntu; cambia según el sistema. Sin la verificación,
alguien entre tu web y la instancia podría desviar los pagos.

Sin acceso a tu servidor web, usa el subdominio también para los alias: `DOMAIN=pay.cheritocafe.com`.

Si cambias `PUBLIC_URL` después, la consola te dará un enlace para crear una passkey nueva.

## Qué wallet usa qué

| Tienes                            | Wallets Lightning (Phoenix y otras) | Sparrow, por el nombre      |
| --------------------------------- | ----------------------------------- | --------------------------- |
| LNbits o Lightning Address        | Sí                                  | No, le falta una dirección  |
| Lo anterior + dirección Bitcoin   | Sí                                  | Solo si la publicas a mano¹ |
| Lo anterior + oferta BOLT12       | Sí                                  | Sí                          |

¹ Phoenix lee primero el registro DNS. Si encuentra uno sin oferta BOLT12, se detiene y no prueba
Lightning Address. Por eso la dirección sola no se publica automáticamente. La oferta BOLT12 debe venir de
una wallet tuya, como Phoenix.

Tu página de pago (`/pay/jorge`) siempre ofrece las dos redes, en un solo QR.

## Compartir un alias

«Compartir» crea un enlace de un solo uso. Quien lo abra crea su passkey y decide dónde recibe. No ve tus
otros alias ni tus claves. «Recuperar alias» le quita el acceso y borra sus destinos.

## Copias y recuperación

Todo está en el volumen `satspath-data`, incluidas la clave de facturas de LNbits y el token del DNS:
guarda las copias en privado. Para copiarlo sin riesgo, para antes el servicio con `docker compose stop`.

Si pierdes todas tus passkeys, crea un enlace nuevo desde el servidor:

```bash
docker compose exec satspath node src/setup-link.mjs
```

## Límites

- Una dirección on-chain fija se reutiliza y cualquiera puede ver sus pagos.
- La página de pago avisa de los pagos por LNbits, no de los on-chain.
- Cada instancia maneja un dominio y una conexión de LNbits.
- No ha tenido una auditoría de seguridad independiente.

## Desarrollo

`npm test`. `bip321`, `bip353-dns`, `dnssec-sdk*`, `offer` y `pinned-fetch` en `src/` vienen de
[daemon-wallet](https://github.com/satspath/daemon-wallet) (`server/aliases/`).
