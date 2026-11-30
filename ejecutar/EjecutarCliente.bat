@echo off
chcp 65001 >nul
setlocal

:: Ir a la carpeta del proyecto (la carpeta padre de "ejecutar"), da igual desde donde se lance
=======
:: Compila y abre el cliente. Necesita cliente_confianza.p12 en la carpeta del proyecto.
::   EjecutarCliente.bat                      servidor: la IP que figura en cliente_confianza.p12 (puerto 8443)
::   EjecutarCliente.bat 192.168.1.20:8443    otro servidor
:: No necesita librerias externas: SHA3, AES, RSA y TLS vienen en Java.
cd /d "%~dp0.."

:: Compilar el cliente en la carpeta "out"; si falla, avisar y salir
echo Compilando el cliente...
javac -encoding UTF-8 -sourcepath . -d out cliente\interfaz\Interfaz.java || (echo ERROR al compilar el cliente. & pause & exit /b 1)

:: Si se ha pasado un servidor como argumento, se le indica al programa
if not "%~1"=="" set "SERVIDOR=-Dcys.servidor=%~1"

:: Abrir la interfaz con javaw (sin dejar una consola abierta)
start "" javaw -Dfile.encoding=UTF-8 %SERVIDOR% -cp out cliente.interfaz.Interfaz