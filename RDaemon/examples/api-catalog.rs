use adms_rdaemon::api_catalog::{API_ENDPOINTS, ApiAccess};

fn main() {
    println!("# ADMS API 访问目录\n");
    println!("此目录由 RDaemon 编译使用的静态 API 清单生成。\n");
    println!("| 方法 | 路径 | 用途 | 访问级别 | 一次性操作授权 |");
    println!("| --- | --- | --- | --- | --- |");
    for endpoint in API_ENDPOINTS {
        let access = match endpoint.access {
            ApiAccess::Public => "公开",
            ApiAccess::Authenticated => "已登录",
            ApiAccess::Permission => "权限",
        };
        let token = if endpoint.requires_op_token {
            "是"
        } else {
            "否"
        };
        println!(
            "| {} | `{}` | {} | {access} | {token} |",
            endpoint.method, endpoint.path, endpoint.name
        );
    }
}
