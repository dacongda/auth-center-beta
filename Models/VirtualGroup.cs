namespace AuthCenter.Models;

// Stored in the group table, but linked to its organization outside the physical tree.
public class VirtualGroup : Group
{
    public VirtualGroup() => IsVirtual = true;

    public int RootGroupId { get; set; }
    public Group RootGroup { get; set; } = null!;
    public string VirtualParentChain { get; set; } = "";
}
