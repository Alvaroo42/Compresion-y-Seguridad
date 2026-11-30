@echo off
chcp 65001 >nul
setlocal
:: Servidor HTTPS (TLS 1.3) del almacen seguro v2. Hace todo en orden:
::   1. Compila el servidor.
::   2. Si no hay certificado, lo crea con keytool para localhost, 127.0.0.1 y las IP de red de este PC.
::      Si ya hay uno y no incluye la IP actual de este PC (otra red), avisa y ofrece crear uno nuevo.
::   3. Arranca el servidor.
:: Uso:
::   EjecutarServidor.bat               puerto 8443
::   EjecutarServidor.bat 9443          otro puerto
::   EjecutarServidor.bat nuevo [9443]  fuerza un certificado nuevo (caducado, contrasena olvidada...)
:: Al crear el certificado la contrasena se pide UNA vez (oculta) y la usan keytool y el servidor.
:: No se guarda en ningun fichero. Si existe la variable CYS_CLAVE_ALMACEN, se usa esa.
:: Crear un certificado nuevo NO borra los usuarios ni la pimienta (servidor_secretos\pimienta.key).
cd /d "%~dp0.."

set "ALMACEN=servidor_secretos\servidor.p12"
set "CERT=servidor_secretos\servidor.crt"
set "NUEVO="
if /i "%~1"=="nuevo" (set "NUEVO=1" & shift)
set "PUERTO=%~1"

:: keytool no siempre esta en el PATH (el instalador de Oracle solo pone java y javac): se busca en el JDK
set "KEYTOOL=keytool"
where keytool >nul 2>nul || for /f "tokens=2 delims==" %%h in ('java -XshowSettings:properties -version 2^>^&1 ^| findstr /c:"java.home"') do for /f "tokens=*" %%t in ("%%h") do set "KEYTOOL=%%t\bin\keytool.exe"

echo Compilando el servidor...
javac -encoding UTF-8 -sourcepath . -d out servidor\ServidorHTTPS.java || goto error

:: IPv4 de las tarjetas con puerta de enlace (la red real; ignora WSL, VirtualBox, Hyper-V...)
set "IPS="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).IPv4Address.IPAddress"`) do call set "IPS=%%IPS%% %%i"

if not exist "%ALMACEN%" set "NUEVO=1"
if not defined NUEVO call :comprobar_ip
if defined NUEVO (
  call :certificado
  if errorlevel 1 goto error
)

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
set "EN_CERT= "
for /f "tokens=1,2" %%a in ('""%KEYTOOL%" -printcert -file "%CERT%""') do if "%%a"=="IPAddress:" call set "EN_CERT=%%EN_CERT%%%%b "
set "FALTAN="
for %%i in (%IPS%) do (
  echo.%EN_CERT%| findstr /c:" %%i " >nul || call set "FALTAN=%%FALTAN%% %%i"
)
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
if not defined CYS_CLAVE_ALMACEN (
  call :pedir_clave
  if errorlevel 1 exit /b 1
)
if not defined CYS_CLAVE_CONFIANZA set "CYS_CLAVE_CONFIANZA=cys-confianza"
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

:pedir_clave
call :leer_oculta "Contrasena nueva para servidor.p12 (min. 6 caracteres)" CLAVE1
if not defined CLAVE1 (echo No puede estar vacia. & goto pedir_clave)
if "%CLAVE1:~5,1%"=="" (echo Minimo 6 caracteres. & goto pedir_clave)
call :leer_oculta "Repitela" CLAVE2
if not "%CLAVE1%"=="%CLAVE2%" (echo No coinciden. & goto pedir_clave)
set "CYS_CLAVE_ALMACEN=%CLAVE1%"
set "CLAVE1=" & set "CLAVE2="
exit /b 0

:leer_oculta
set "%2="
for /f "usebackq delims=" %%p in (`powershell -NoProfile -Command "$s = Read-Host '%~1' -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "%2=%%p"
exit /b 0