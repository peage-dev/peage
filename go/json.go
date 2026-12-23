package peage

import (
	"encoding/json"
	"errors"
	"fmt"
)

// jsonObject keeps field names as they are: decoding into a struct would also
// accept them in another letter case.
type jsonObject map[string]any

func parseJSONObject(data []byte) (jsonObject, error) {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("JSON value is not an object")
	}
	return object, nil
}

func (o jsonObject) text(name string) (string, error) {
	text, ok := o[name].(string)
	if !ok {
		return "", fmt.Errorf("%s is missing or not a string", name)
	}
	return text, nil
}

func (o jsonObject) object(name string) (jsonObject, error) {
	object, ok := o[name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is missing or not an object", name)
	}
	return object, nil
}

func (o jsonObject) texts(name string) ([]string, error) {
	items, ok := o[name].([]any)
	if !ok {
		return nil, fmt.Errorf("%s is missing or not a list", name)
	}
	texts := make([]string, len(items))
	for i, item := range items {
		if texts[i], ok = item.(string); !ok {
			return nil, fmt.Errorf("%s holds something other than strings", name)
		}
	}
	return texts, nil
}
