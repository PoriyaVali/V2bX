# GAX internal error descriptor

Mihomo's outbound adapter package links EasyTier. EasyTier and Google GAX
both register a protobuf file named `error.proto` and a message called
`error.Error`. When the two libraries are linked together the executable
panics during package initialization, before the CLI can run.

The pinned source repair changes the file path in GAX's internal descriptor
to `gax/error.proto` and its package to `gaxpb`, including the qualified
reference to the nested status message. The descriptor path length changes
from 11 to 15 bytes. Message fields, wire tags and Go types stay the same.
Global protobuf conflict checks stay enabled.

The preparation script verifies the module, patch and file digests and applies
the change in a staging directory. Docker and the release workflow already
use the resulting module graph. When upgrading either dependency, check
whether the name conflict still exists by starting a release-tag binary.
Remove the repair once upstream has resolved both collisions.
