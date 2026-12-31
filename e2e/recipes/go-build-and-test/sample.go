package sample

import (
	"github.com/google/uuid"
	"golang.org/x/text/language"
)

func ID() string { return uuid.NewString() + language.English.String() }
