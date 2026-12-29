package fstools

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"graftyvul/pkg/tools"
)

const (
	defaultTreeDepth = 2
	maxTreeEntries   = 500
)

// generatedFolders holds the folders of dependencies and build results. The
// tree names them and does not list them.
var generatedFolders = map[string]bool{
	".git": true, ".gradle": true, ".next": true, ".venv": true, "__pycache__": true, "bower_components": true,
	"build": true, "coverage": true, "dist": true, "node_modules": true, "obj": true, "target": true, "vendor": true, "venv": true,
}

type GetDirectoryTreeToolArgs struct {
	Path       string `json:"path,omitempty" description:"Folder to list, relative to the repository root. The default is the root."`
	Depth      int    `json:"depth,omitempty" description:"Number of folder levels to list. The default is 2."`
	ShowHidden bool   `json:"show_hidden,omitempty" description:"List also the files and folders whose name starts with a dot."`
}

// CreateGetDirectoryTreeTool returns the tool that lists the folders below root.
func CreateGetDirectoryTreeTool(root string) tools.Func[GetDirectoryTreeToolArgs, string] {
	return tools.Func[GetDirectoryTreeToolArgs, string]{
		Name:        GetDirectoryTreeToolName,
		Description: "List the files and folders of the repository as a tree. Folders of dependencies and build results are named but not listed.",
		Call: func(_ context.Context, args GetDirectoryTreeToolArgs) (string, error) {
			folder, err := ResolvePathWithinRoot(root, args.Path)
			if err != nil {
				return "", err
			}
			listing := tree{showHidden: args.ShowHidden}
			if err := listing.add(folder, cmp.Or(max(args.Depth, 0), defaultTreeDepth), ""); err != nil {
				return "", err
			}
			if listing.entries == 0 {
				return "The folder is empty.", nil
			}
			if listing.entries > maxTreeEntries {
				fmt.Fprintf(&listing.text, "[Only the first %d entries are listed. List one of the folders to see more.]\n", maxTreeEntries)
			}
			return listing.text.String(), nil
		},
	}
}

type tree struct {
	showHidden bool
	entries    int
	text       strings.Builder
}

// add lists folder and depth-1 levels of folders in it, each level with two more
// spaces of indentation.
func (t *tree) add(folder string, depth int, indentation string) error {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") && !t.showHidden {
			continue
		}
		t.entries++
		if t.entries > maxTreeEntries {
			return nil
		}
		if !entry.IsDir() {
			fmt.Fprintf(&t.text, "%s%s\n", indentation, name)
			continue
		}
		if generatedFolders[name] {
			fmt.Fprintf(&t.text, "%s%s/ (not listed)\n", indentation, name)
			continue
		}
		fmt.Fprintf(&t.text, "%s%s/\n", indentation, name)
		if depth == 1 {
			continue
		}
		if err := t.add(filepath.Join(folder, name), depth-1, indentation+"  "); err != nil {
			return err
		}
	}
	return nil
}
