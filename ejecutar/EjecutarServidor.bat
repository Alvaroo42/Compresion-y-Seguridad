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

:: keytool no siempre esta en el PATH (el instalador de Oracle solo pone java y javac): se busca en el JDK
set "KEYTOOL=keytool"
where keytool >nul 2>nul || for /f "tokens=2 delims==" %%h in ('java -XshowSettings:properties -version 2^>^&1 ^| findstr /c:"java.home"') do for /f "tokens=*" %%t in ("%%h") do set "KEYTOOL=%%t\bin\keytool.exe"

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
echo ERROR. Esta instalado el JDK 17 o superior?
pause
exit /b 1

:: ---------- subrutinas ----------

:comprobar_ip
if not exist "%CERT%" exit /b 0
"%KEYTOOL%" -printcert -file "%CERT%" > servidor_secretos\cert.txt 2>nul
set "FALTAN="
for %%i in (%IPS%) do (
  findstr /r /c:"IPAddress: %%i$" servidor_secretos\cert.txt >nul || call set "FALTAN=%%FALTAN%% %%i"
)
del servidor_secretos\cert.txt
if not defined FALTAN exit /b 0
echo.
echo AVISO: el certificado no incluye la IP de este PC:%FALTAN%
echo Los clientes de otros PC no podran conectar por esa IP. Si creas uno nuevo,
echo hay que volver a copiar cliente_confianza.p12 a cada cliente.
choice /c SN /m "Crear un certificado nuevo"
if errorlevel 2 exit /b 0
set "NUEVO=1"
exit /b 0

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
for %%i in (%IPS%) do call set "SAN=%%SAN%%,ip:%%i"
if not exist servidor_secretos mkdir servidor_secretos
del /q "%ALMACEN%" "%CERT%" cliente_confianza.p12 2>nul

echo.
echo [1/3] Par de claves RSA-2048 y certificado del servidor (%SAN%)
"%KEYTOOL%" -genkeypair -alias servidor -keyalg RSA -keysize 2048 -validity 365 -storetype PKCS12 ^
  -keystore "%ALMACEN%" -storepass:env CYS_CLAVE_ALMACEN ^
  -dname "CN=localhost, OU=CyS, O=Universidad de Alicante, C=ES" -ext "SAN=%SAN%" || exit /b 1
echo [2/3] Exportar el certificado publico
"%KEYTOOL%" -exportcert -alias servidor -keystore "%ALMACEN%" -storepass:env CYS_CLAVE_ALMACEN -rfc -file "%CERT%" || exit /b 1
echo [3/3] Almacen de confianza del cliente
"%KEYTOOL%" -importcert -alias servidor -file "%CERT%" -noprompt -storetype PKCS12 ^
  -keystore cliente_confianza.p12 -storepass:env CYS_CLAVE_CONFIANZA || exit /b 1

echo.
echo Certificado creado para: %SAN%
echo Huella SHA-256 (comparala con la que veas en cada cliente):
"%KEYTOOL%" -printcert -file "%CERT%" | findstr /C:"SHA256:"
echo Copia cliente_confianza.p12 a la carpeta del proyecto de cada PC cliente.
echo.
exit /b 0
