package controlstate

import "context"

const securitySchema = `
CREATE TABLE deployment_grants(id TEXT PRIMARY KEY, secret_hash BLOB NOT NULL CHECK(length(secret_hash)=32), record BLOB NOT NULL CHECK(length(record)<=1048576)) STRICT;
CREATE TABLE access_snapshot(id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL CHECK(length(payload)<=1048576)) STRICT;
INSERT INTO access_snapshot VALUES(1,CAST('{"policies":[],"internal_only":[]}' AS BLOB));
CREATE TABLE security_results(id TEXT PRIMARY KEY REFERENCES control_operations(id), action TEXT NOT NULL, result BLOB NOT NULL CHECK(length(result)<=1048576)) STRICT;
`

const registrationSchema = `
CREATE TABLE registration_generations(instance_id TEXT PRIMARY KEY,service_id TEXT NOT NULL,generation TEXT NOT NULL,grant_id TEXT NOT NULL) STRICT;
`

const registrySchema = `
CREATE TABLE registry_snapshot(id INTEGER PRIMARY KEY CHECK(id=1), operation_id TEXT NOT NULL, revision TEXT NOT NULL, payload BLOB NOT NULL CHECK(length(payload)<=1048576)) STRICT;
INSERT INTO registry_snapshot VALUES(1,'','0',X'');
CREATE INDEX security_results_action ON security_results(action);
`

// Upgrade explicitly advances provisioned v1/v2/v3/v4/v5 state to v6 under owner lock.
// Open never migrates implicitly. Network ownership is not restored after restart.
func Upgrade(ctx context.Context, config Config) error {
	var store *Store
	var err error
	for _, version := range []int{1, 2, 3, 4, 5, 6} {
		store, err = openVersion(ctx, config, version)
		if err == nil {
			break
		}
	}
	if err != nil {
		return ErrUnavailable
	}
	defer store.Close()
	if store.version == 6 {
		return nil
	}
	if config.CredentialRevocations != nil || store.version < 5 && config.UserRevocations != nil {
		return ErrConfig
	}
	conn, err := store.connection(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if _, err := store.metadata(ctx, tx); err != nil {
		return err
	}
	migration := `ALTER TABLE control_metadata RENAME TO control_metadata_old;
 CREATE TABLE control_metadata(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=6),epoch BLOB NOT NULL CHECK(length(epoch)=32),revision TEXT NOT NULL) STRICT;
 INSERT INTO control_metadata SELECT id,6,epoch,revision FROM control_metadata_old;
 DROP TABLE control_metadata_old;`
	if store.version == 1 {
		migration += securitySchema
	}
	if store.version < 3 {
		migration += registrationSchema
	}
	if store.version < 4 {
		migration += registrySchema
	}
	if store.version < 5 {
		migration += userRevocationSchema
		migration += "INSERT INTO user_revocation_state VALUES(1,X'',0);"
	}
	migration += credentialSourceSchema
	migration += "INSERT INTO credential_source_state VALUES(1,X'','0',0);"
	if _, err := tx.ExecContext(ctx, migration); err != nil {
		return ErrUnavailable
	}
	if err := store.checkFiles(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return store.checkFiles()
}
