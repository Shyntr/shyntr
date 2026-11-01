// Package gormtx carries a GORM transaction in a context, so writes made by
// different stores can commit or roll back together. A store opts in by taking its
// handle from DB; without a transaction in the context it uses its own handle, so
// callers that never start one are unaffected.
package gormtx

import (
	"context"

	"gorm.io/gorm"
)

type txKey struct{}

// DB returns the transaction carried by ctx, or fallback bound to ctx.
func DB(ctx context.Context, fallback *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok && tx != nil {
		return tx
	}
	return fallback.WithContext(ctx)
}

// Run executes fn in one transaction on db. fn receives a context carrying the
// transaction; returning an error rolls everything back.
func Run(ctx context.Context, db *gorm.DB, fn func(ctx context.Context) error) error {
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, txKey{}, tx))
	})
}

// Runner binds Run to db.
type Runner func(ctx context.Context, fn func(ctx context.Context) error) error

// NewRunner returns a Runner for db.
func NewRunner(db *gorm.DB) Runner {
	return func(ctx context.Context, fn func(ctx context.Context) error) error {
		return Run(ctx, db, fn)
	}
}
