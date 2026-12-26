namespace AuthCenter.Models;

/// <summary>单行平台级设置。id 固定为 1；未配置默认登录组织时保存 NULL，表示使用 built-in。</summary>
public sealed class SystemSetting
{
    public const int SingletonId = 1;

    public int Id { get; set; } = SingletonId;
    public int? DefaultLoginGroupId { get; set; }
    public Group? DefaultLoginGroup { get; set; }
    /// <summary>true 时裸访问登录页不预设组织，由用户从可登录的顶级组织中选择。</summary>
    public bool AllowUserChoice { get; set; }
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
    public string? UpdatedBy { get; set; }
}
