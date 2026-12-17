package classify

// route is one REST operation from the AWS models. The generated table is built from it by
// tools/gen; keep the fields in step with that program.
type route struct {
	Operation string
	Method    string
	Path      string   // "/{Bucket}/{Key+}"; a trailing + is a greedy label
	Query     []string // query keys, or key=value pairs, that the URI template requires
	ReqQuery  []string // required input members bound to a query key
	ReqHeader []string // required input members bound to a header, lower-case
	Resource  string   // name of the path label that identifies the resource, or ""
}
