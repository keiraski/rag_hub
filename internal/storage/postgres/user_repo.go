package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"rag-hub/internal/domain/entity"
	"rag-hub/internal/domain/ports"
)

var _ ports.UserRepository = (*UserRepo)(nil)

// UserRepo manages users, roles, and revocable JWT sessions in PostgreSQL.
type UserRepo struct {
	pool *pgxpool.Pool
}

// NewUserRepo constructs a UserRepo.
func NewUserRepo(pool *pgxpool.Pool) *UserRepo {
	return &UserRepo{pool: pool}
}

func (r *UserRepo) GetByID(ctx context.Context, id string) (entity.User, error) {
	return r.scanOneUser(ctx, userSelectSQL+` WHERE u.id = $1::uuid GROUP BY u.id`, id)
}

func (r *UserRepo) GetByEmail(ctx context.Context, email string) (entity.User, error) {
	return r.scanOneUser(ctx, userSelectSQL+` WHERE lower(u.email) = lower($1) GROUP BY u.id`, email)
}

const userSelectSQL = `
	SELECT u.id::text, u.email, u.full_name, u.password_hash, u.is_active,
	       COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), '{}'),
	       u.created_at
	FROM users u
	LEFT JOIN user_roles ur ON ur.user_id = u.id
	LEFT JOIN roles r ON r.id = ur.role_id`

func (r *UserRepo) scanOneUser(ctx context.Context, query string, args ...any) (entity.User, error) {
	var u entity.User
	err := r.pool.QueryRow(ctx, query, args...).Scan(
		&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.IsActive, &u.Roles, &u.CreatedAt,
	)
	if err != nil {
		return entity.User{}, fmt.Errorf("postgres.UserRepo.scanOneUser: %w", err)
	}
	return u, nil
}

func (r *UserRepo) List(ctx context.Context) ([]entity.User, error) {
	rows, err := r.pool.Query(ctx, userSelectSQL+` GROUP BY u.id ORDER BY u.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("postgres.UserRepo.List: %w", err)
	}
	defer rows.Close()

	var out []entity.User
	for rows.Next() {
		var u entity.User
		if err := rows.Scan(&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.IsActive, &u.Roles, &u.CreatedAt); err != nil {
			return nil, fmt.Errorf("postgres.UserRepo.List scan: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *UserRepo) Create(ctx context.Context, user entity.User, roleIDs []string) (entity.User, error) {
	if user.ID == "" {
		user.ID = uuid.NewString()
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return entity.User{}, fmt.Errorf("postgres.UserRepo.Create begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		INSERT INTO users (id, email, full_name, password_hash, is_active)
		VALUES ($1::uuid, $2, $3, $4, $5)`,
		user.ID, user.Email, user.FullName, user.PasswordHash, user.IsActive,
	); err != nil {
		return entity.User{}, fmt.Errorf("postgres.UserRepo.Create insert: %w", err)
	}
	if err := assignRolesTx(ctx, tx, user.ID, roleIDs, ""); err != nil {
		return entity.User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return entity.User{}, fmt.Errorf("postgres.UserRepo.Create commit: %w", err)
	}
	return r.GetByID(ctx, user.ID)
}

func (r *UserRepo) SetActive(ctx context.Context, id string, active bool) error {
	tag, err := r.pool.Exec(ctx, `UPDATE users SET is_active = $2 WHERE id = $1::uuid`, id, active)
	if err != nil {
		return fmt.Errorf("postgres.UserRepo.SetActive: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("postgres.UserRepo.SetActive: %w", pgx.ErrNoRows)
	}
	return nil
}

func (r *UserRepo) SetRoles(ctx context.Context, userID string, roleIDs []string, assignedBy string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres.UserRepo.SetRoles begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id = $1::uuid`, userID); err != nil {
		return fmt.Errorf("postgres.UserRepo.SetRoles clear: %w", err)
	}
	if err := assignRolesTx(ctx, tx, userID, roleIDs, assignedBy); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func assignRolesTx(ctx context.Context, tx pgx.Tx, userID string, roleRefs []string, assignedBy string) error {
	if len(roleRefs) == 0 {
		return nil
	}
	var byPtr *string
	if assignedBy != "" {
		byPtr = &assignedBy
	}
	for _, ref := range roleRefs {
		if ref == "" {
			continue
		}
		var roleID string
		if _, err := uuid.Parse(ref); err == nil {
			roleID = ref
		} else {
			if err := tx.QueryRow(ctx, `SELECT id::text FROM roles WHERE name = $1`, ref).Scan(&roleID); err != nil {
				return fmt.Errorf("postgres.assignRolesTx lookup %q: %w", ref, err)
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_roles (user_id, role_id, assigned_by)
			VALUES ($1::uuid, $2::uuid, $3::uuid)
			ON CONFLICT DO NOTHING`, userID, roleID, byPtr); err != nil {
			return fmt.Errorf("postgres.assignRolesTx insert: %w", err)
		}
	}
	return nil
}

func (r *UserRepo) ListRoles(ctx context.Context) ([]entity.Role, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, name, description, is_system, created_at
		FROM roles ORDER BY is_system DESC, name ASC`)
	if err != nil {
		return nil, fmt.Errorf("postgres.UserRepo.ListRoles: %w", err)
	}
	defer rows.Close()

	var out []entity.Role
	for rows.Next() {
		var rl entity.Role
		if err := rows.Scan(&rl.ID, &rl.Name, &rl.Description, &rl.IsSystem, &rl.CreatedAt); err != nil {
			return nil, fmt.Errorf("postgres.UserRepo.ListRoles scan: %w", err)
		}
		out = append(out, rl)
	}
	return out, rows.Err()
}

func (r *UserRepo) CreateRole(ctx context.Context, role entity.Role) (entity.Role, error) {
	if role.ID == "" {
		role.ID = uuid.NewString()
	}
	var out entity.Role
	err := r.pool.QueryRow(ctx, `
		INSERT INTO roles (id, name, description, is_system)
		VALUES ($1::uuid, $2, $3, $4)
		RETURNING id::text, name, description, is_system, created_at`,
		role.ID, role.Name, role.Description, role.IsSystem,
	).Scan(&out.ID, &out.Name, &out.Description, &out.IsSystem, &out.CreatedAt)
	if err != nil {
		return entity.Role{}, fmt.Errorf("postgres.UserRepo.CreateRole: %w", err)
	}
	return out, nil
}

func (r *UserRepo) SaveSession(ctx context.Context, sess entity.Session) error {
	if sess.ID == "" {
		sess.ID = uuid.NewString()
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO sessions (id, user_id, token_jti, expires_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4)`,
		sess.ID, sess.UserID, sess.TokenJTI, sess.ExpiresAt)
	if err != nil {
		return fmt.Errorf("postgres.UserRepo.SaveSession: %w", err)
	}
	return nil
}

func (r *UserRepo) IsSessionActive(ctx context.Context, jti string) (bool, error) {
	var active bool
	err := r.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sessions s
			JOIN users u ON u.id = s.user_id
			WHERE s.token_jti = $1::uuid
			  AND s.revoked_at IS NULL
			  AND s.expires_at > now()
			  AND u.is_active = TRUE
		)`, jti).Scan(&active)
	if err != nil {
		return false, fmt.Errorf("postgres.UserRepo.IsSessionActive: %w", err)
	}
	return active, nil
}

func (r *UserRepo) RevokeSession(ctx context.Context, jti string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE token_jti = $1::uuid AND revoked_at IS NULL`, jti)
	if err != nil {
		return fmt.Errorf("postgres.UserRepo.RevokeSession: %w", err)
	}
	return nil
}
