@echo off
:: Usar UTF-8 en la consola para que las tildes se vean bien
chcp 65001 >nul
:: Las variables que se creen aqui no salen de este script
setlocal

:: Uso:
::   EjecutarServidor.bat               arranca en el puerto 8443
::   EjecutarServidor.bat 9443          arranca en otro puerto
::   EjecutarServidor.bat nuevo [9443]  crea antes un certificado nuevo (caducado, otra red...)
:: Crear un certificado nuevo NO borra los usuarios ni la pimienta.

:: Ir a la carpeta del proyecto (la carpeta padre de "ejecutar"), da igual desde donde se lance
cd /d "%~dp0.."

set "ALMACEN=servidor_secretos\servidor.p12"
set "CERT=servidor_secretos\servidor.crt"
:: Fichero con la contrasena aleatoria de servidor.p12 (servidor_secretos no se sube al repositorio)
set "CLAVE=servidor_secretos\clave_almacen.txt"

:: Leer los argumentos: "nuevo" (opcional) y el puerto (opcional)
if /i "%~1"=="nuevo" (set "NUEVO=1" & shift)
set "PUERTO=%~1"

:: Compilar el servidor en la carpeta "out"; si falla, avisar y salir
echo Compilando el servidor...
javac -encoding UTF-8 -sourcepath . -d out servidor\ServidorHTTPS.java || goto error

:: Si falta el certificado o su contrasena (o se ha pedido uno nuevo), crear ambos
if not exist "%ALMACEN%" set "NUEVO=1"
if not exist "%CLAVE%" set "NUEVO=1"
if defined NUEVO call :certificado || goto error

:: Leer la contrasena del fichero y pasarsela al servidor en CYS_CLAVE_ALMACEN (asi no la pide)
set /p CYS_CLAVE_ALMACEN=<"%CLAVE%"

:: Arrancar el servidor
java -Dfile.encoding=UTF-8 -cp out servidor.ServidorHTTPS %PUERTO%
pause
exit /b 0

:error
echo.
echo ERROR. Esta instalado el JDK 17 o superior (javac y keytool en el PATH)?
pause
exit /b 1


:: ---------- Crear el certificado del servidor ----------
:certificado
:: Contrasena aleatoria: 24 bytes de un generador criptografico (RandomNumberGenerator) en hexadecimal (48 caracteres).
:: Nadie tiene que escribirla ni recordarla: se guarda en servidor_secretos\clave_almacen.txt
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') })"`) do set "CYS_CLAVE_ALMACEN=%%p"
if not defined CYS_CLAVE_ALMACEN exit /b 1
:: La contrasena del almacen del cliente no es secreta (solo guarda el certificado publico)
if not defined CYS_CLAVE_CONFIANZA set "CYS_CLAVE_CONFIANZA=cys-confianza"

:: Nombres con los que se podra conectar: localhost, 127.0.0.1 y las IP de red de este PC
:: (solo tarjetas con puerta de enlace, asi se ignoran WSL, VirtualBox, Hyper-V...)
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).IPv4Address.IPAddress -join ' '"`) do set "IPS=%%i"
set "SAN=dns:localhost,ip:127.0.0.1"
if defined IPS set "SAN=%SAN%,ip:%IPS: =,ip:%"

:: Borrar el certificado anterior, si lo hay, y guardar la contrasena nueva
mkdir servidor_secretos 2>nul
del /q "%ALMACEN%" "%CERT%" "%CLAVE%" cliente_confianza.p12 2>nul
>"%CLAVE%" echo %CYS_CLAVE_ALMACEN%

:: 1) Par de claves RSA-2048 y certificado autofirmado del servidor, valido 1 ano
keytool -genkeypair -alias servidor -keyalg RSA -keysize 2048 -validity 365 -storetype PKCS12 ^
  -keystore "%ALMACEN%" -storepass:env CYS_CLAVE_ALMACEN ^
  -dname "CN=localhost, OU=CyS, O=Universidad de Alicante, C=ES" -ext "SAN=%SAN%" || exit /b 1
:: 2) Exportar el certificado publico a servidor.crt
keytool -exportcert -alias servidor -keystore "%ALMACEN%" -storepass:env CYS_CLAVE_ALMACEN -rfc -file "%CERT%" || exit /b 1
:: 3) Crear cliente_confianza.p12: lo unico en lo que confian los clientes
keytool -importcert -alias servidor -file "%CERT%" -noprompt -storetype PKCS12 ^
  -keystore cliente_confianza.p12 -storepass:env CYS_CLAVE_CONFIANZA || exit /b 1

echo.
echo Certificado creado para: %SAN%
echo Copia cliente_confianza.p12 a la carpeta del proyecto de cada PC cliente.
echo.
exit /b 0
