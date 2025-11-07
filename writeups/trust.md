# Trust

Dificultad: Muy fácil

## Reconocimiento

```
ping -c 1 172.18.0.2
```

> PING 172.18.0.2 (172.18.0.2) 56(84) bytes of data.\
> 64 bytes from 172.18.0.2: icmp\_seq=1 ttl=64 time=0.053 ms
>
> \--- 172.18.0.2 ping statistics ---\
> 1 packets transmitted, 1 received, 0% packet loss, time 0ms\
> rtt min/avg/max/mdev = 0.053/0.053/0.053/0.000 ms

**TTL=64** → Posible sistema Linux

Host activo y respondiendo

```
nmap -p- -sS --min-rate 5000 --open -vvv -n -Pn 172.18.0.2
```

**Puertos abiertos:**

* **22/tcp** - SSH
* **80/tcp** - HTTP

```
nmap -sCV -p22,80 172.18.0.2
```

**Servicios detectados:**

* **SSH:** OpenSSH 9.2p1 Debian
* **HTTP:** Apache 2.4.57 (Debian)

Al conectarnos al puerto 80, se encuentra la página por defecto de Apache "It works". Por ello intentamos hacer un fuzzing de directorios para encontrar algo:&#x20;

```
gobuster dir -u http://172.18.0.2/ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -x html,php,txt,php.bak
```

Con esto se encuentra un hallazgo crítico, que muestra el siguiente mensaje:

* `secret.php` → **"Hola Mario, Esta web no se puede hackear."**

## Explotación



## Escalada

