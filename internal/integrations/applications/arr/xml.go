package arr

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
)

// SetAuthentication updates config.xml without touching the application database.
func SetAuthentication(path, method string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return SetAuthenticationBytes(b, method)
}

// SetAuthenticationBytes performs the same conservative update for callers
// that stage config.xml in an ArrGate transaction before replacing it.
func SetAuthenticationBytes(b []byte, method string) ([]byte, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var out bytes.Buffer
	enc := xml.NewEncoder(&out)
	found := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "AuthenticationMethod" {
				found = true
				if err := enc.EncodeToken(t); err != nil {
					return nil, err
				}
				if err := enc.EncodeToken(xml.CharData(method)); err != nil {
					return nil, err
				}
				if _, err := dec.Token(); err != nil { // original character data
					return nil, err
				}
				if _, err := dec.Token(); err != nil { // original closing element
					return nil, err
				}
				if err := enc.EncodeToken(xml.EndElement{Name: t.Name}); err != nil {
					return nil, err
				}
				continue
			}
		}
		if err := enc.EncodeToken(tok); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, fmt.Errorf("authentication method was not present; refusing to inject a duplicate XML setting")
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
