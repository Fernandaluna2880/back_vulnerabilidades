package models

import "errors"

var (
	ErrNotFound           = errors.New("recurso no encontrado")
	ErrForbidden          = errors.New("acceso denegado")
	ErrConflict           = errors.New("el recurso ya existe")
	ErrInvalidCredentials = errors.New("credenciales inválidas")
	ErrMFARequired        = errors.New("se requiere verificación MFA")
	ErrTokenReuse         = errors.New("reuso de refresh token detectado")
	ErrTokenExpired       = errors.New("refresh token expirado")
	ErrUnauthorized       = errors.New("autenticación requerida")
	ErrRateLimited        = errors.New("demasiadas solicitudes")
	ErrInvalidTarget      = errors.New("objetivo de análisis inválido")
)
