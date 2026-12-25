package mysqlclient

// CatalogServer returns the managed address to pin in RootSchema.CheckedServer
// and compare with CheckLoginPrivileges. A site cannot choose this address.
func CatalogServer() (string, error) {
	// As in AdminServerQuery, mocked queries have no server to look up.
	if getRootQueryMock() != nil {
		return "localhost", nil
	}
	return adminServerAddr()
}
