package spidsaml

import (
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/beevik/etree"
)

const testIDPEntityID = "https://idp.example.org"

// receiveLogoutRequest returns the LogoutRequest that the SP reads and validates
// when an Identity Provider starts a logout. The Identity Provider signs with the
// same test key of the SP.
func receiveLogoutRequest(t *testing.T, sp *SP) *LogoutRequestIn {
	t.Helper()

	sp.IDP = map[string]*IDP{
		testIDPEntityID: {
			EntityID: testIDPEntityID,
			Certs:    []*x509.Certificate{sp.GetCert()},
			SLOResURLs: map[SAMLBinding]string{
				HTTPRedirect: testIDPEntityID + "/slo",
				HTTPPost:     testIDPEntityID + "/slo",
			},
		},
	}

	idpMessage := outMessage{}
	idpMessage.SP = sp
	url := idpMessage.RedirectURL(logoutUrl(), []byte(`<samlp:LogoutRequest
		xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
		xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
		ID="_logout_request" Version="2.0" Destination="`+logoutUrl()+`">
			<saml:Issuer>`+testIDPEntityID+`</saml:Issuer>
			<samlp:SessionIndex>_session</samlp:SessionIndex>
		</samlp:LogoutRequest>`), "SAMLRequest")

	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal("Failed to create request with error ", err)
	}
	logoutreq, err := sp.ParseLogoutRequest(request)
	if err != nil {
		t.Fatal("Failed to parse logout request with error ", err)
	}
	if err := logoutreq.Validate(request); err != nil {
		t.Fatal("Failed to validate logout request with error ", err)
	}
	return logoutreq
}

func TestLogoutResponseOut_XML(t *testing.T) {
	const statusPrefix = "urn:oasis:names:tc:SAML:2.0:status:"
	cases := []struct {
		name        string
		status      LogoutStatus
		statusCodes []string
	}{
		{
			name:        "Success",
			status:      SuccessLogout,
			statusCodes: []string{statusPrefix + "Success"},
		},
		{
			name:        "Partial logout",
			status:      PartialLogout,
			statusCodes: []string{statusPrefix + "Requester", statusPrefix + "PartialLogout"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp := createSPForTes()
			logoutres, err := sp.NewLogoutResponse(receiveLogoutRequest(t, sp), tc.status)
			if err != nil {
				t.Fatal("Failed to create logout response with error ", err)
			}

			doc := etree.NewDocument()
			if err := doc.ReadFromBytes(logoutres.XML(HTTPRedirect)); err != nil {
				t.Fatal("Logout response is not valid XML: ", err)
			}

			if id := doc.Root().SelectAttrValue("InResponseTo", ""); id != "_logout_request" {
				t.Errorf("InResponseTo = '%s'", id)
			}
			var statusCodes []string
			for _, el := range doc.FindElements("/LogoutResponse/Status//StatusCode") {
				statusCodes = append(statusCodes, el.SelectAttrValue("Value", ""))
			}
			if len(statusCodes) != len(tc.statusCodes) {
				t.Fatalf("StatusCode values = %v, expected %v", statusCodes, tc.statusCodes)
			}
			for i := range statusCodes {
				if statusCodes[i] != tc.statusCodes[i] {
					t.Errorf("StatusCode values = %v, expected %v", statusCodes, tc.statusCodes)
				}
			}
		})
	}
}

func TestLogoutResponseOut_RedirectURL(t *testing.T) {
	sp := createSPForTes()
	logoutres, err := sp.NewLogoutResponse(receiveLogoutRequest(t, sp), SuccessLogout)
	if err != nil {
		t.Fatal("Failed to create logout response with error ", err)
	}

	request, err := http.NewRequest(http.MethodGet, logoutres.RedirectURL(), nil)
	if err != nil {
		t.Fatal("Failed to create request with error ", err)
	}
	received := inMessage{}
	if err := received.read(request, "SAMLResponse"); err != nil {
		t.Fatal("Failed to read logout response with error ", err)
	}
	if received.doc.FindElement("/LogoutResponse/Status/StatusCode") == nil {
		t.Errorf("The logout response has no StatusCode: %s", received.XML)
	}
}

func TestSP_NewLogoutResponse_NotValidated(t *testing.T) {
	logoutreq := &LogoutRequestIn{}
	if err := logoutreq.SetXML([]byte(`<LogoutRequest ID="_logout_request" />`)); err != nil {
		t.Fatal("Failed to parse logout request with error ", err)
	}

	if _, err := createSPForTes().NewLogoutResponse(logoutreq, SuccessLogout); err == nil {
		t.Error("NewLogoutResponse should fail when the request has not been validated")
	}
}
