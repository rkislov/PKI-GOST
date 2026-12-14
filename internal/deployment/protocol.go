package deployment

type EnrollmentRequest struct {
	Profile string `json:"profile"`
	CSR     []byte `json:"csr"`
}

type EnrollmentStatus struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Rejection   string `json:"rejection,omitempty"`
	Certificate []byte `json:"certificate,omitempty"`
}
