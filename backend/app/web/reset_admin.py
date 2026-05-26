"""
reset_admin.py - Restablece la contraseña de un usuario por consola

Uso dentro del contenedor:
    docker compose exec servidor python3 -m app.web.reset_admin

O directamente:
    docker compose exec servidor python3 /app/app/web/reset_admin.py
"""

import getpass
import sys


def main():
    print("=" * 50)
    print("  IoT-Guardian - Restablecimiento de contraseña")
    print("=" * 50)

    # Importar aquí para no depender del contexto Flask
    from app.web.cuentas import (
        inicializar_tabla_usuarios,
        listar_usuarios,
        resetear_clave,
        crear_usuario,
        hay_usuarios,
    )

    inicializar_tabla_usuarios()

    usuarios = listar_usuarios()
    if not usuarios:
        print("\nNo hay usuarios registrados. Creando cuenta de administrador...")
        usuario = input("Nombre de usuario: ").strip()
    else:
        print(f"\nUsuarios registrados: {', '.join(usuarios)}")
        usuario = input("Usuario a modificar: ").strip()

    # Solicitar nueva contraseña sin mostrarla en pantalla
    while True:
        clave = getpass.getpass("Nueva contraseña: ")
        confirmacion = getpass.getpass("Confirmar contraseña: ")
        if clave == confirmacion:
            break
        print("Las contraseñas no coinciden. Intenta de nuevo.")

    if len(clave) < 8:
        print("❌ La contraseña debe tener al menos 8 caracteres.")
        sys.exit(1)

    # Crear o actualizar según si el usuario ya existe
    if usuario in usuarios:
        exito = resetear_clave(usuario, clave)
        accion = "actualizada"
    else:
        exito = crear_usuario(usuario, clave)
        accion = "creada"

    if exito:
        print(f"\n✅ Contraseña {accion} correctamente para '{usuario}'.")
    else:
        print(f"\n❌ Error al modificar la cuenta de '{usuario}'.")
        sys.exit(1)


if __name__ == "__main__":
    main()
