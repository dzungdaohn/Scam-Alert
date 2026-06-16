"""
CLI để test ScamAlert Agent nhanh, không cần chạy server.
Dùng: python main.py
"""
import json
import sys
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import print as rprint
from agent import analyze

console = Console()


def print_result(result: dict):
    score = result.get("risk_score", 0)
    verdict = result.get("verdict", "UNKNOWN")
    verdict_vi = result.get("verdict_vi", "Không xác định")

    # Màu theo mức độ
    if verdict == "SAFE" or score <= 25:
        color = "green"
        icon = "✅"
    elif verdict == "SCAM" or score >= 61:
        color = "red"
        icon = "🚨"
    else:
        color = "yellow"
        icon = "⚠️"

    # Header
    console.print()
    console.print(Panel(
        f"[bold {color}]{icon} {verdict_vi}[/bold {color}]\n"
        f"[dim]Điểm rủi ro: {score}/100[/dim]",
        title="[bold]Kết quả ScamAlert[/bold]",
        border_style=color
    ))

    # Red flags
    flags = result.get("red_flags", [])
    if flags:
        console.print("\n[bold red]🚩 Dấu hiệu cảnh báo:[/bold red]")
        for f in flags:
            console.print(f"  • {f}")

    # Analysis
    analysis = result.get("analysis", "")
    if analysis:
        console.print("\n[bold]🔬 Phân tích:[/bold]")
        console.print(f"  [dim]{analysis}[/dim]")

    # Recommendation
    rec = result.get("recommendation", "")
    if rec:
        console.print()
        console.print(Panel(f"[cyan]{rec}[/cyan]", title="✅ Khuyến nghị", border_style="blue"))

    # Sources
    sources = result.get("sources_checked", [])
    if sources:
        console.print(f"\n[dim]Nguồn đã kiểm tra: {', '.join(sources)}[/dim]")
    console.print()


def main():
    console.print("[bold]🛡️  ScamAlert AI — Kiểm tra lừa đảo[/bold]")
    console.print("[dim]Nhấn Ctrl+C để thoát\n[/dim]")

    while True:
        try:
            console.print("[bold cyan]Nhập nội dung cần kiểm tra[/bold cyan] (tin nhắn / link / SĐT / STK):")
            text = input("> ").strip()

            if not text:
                continue

            console.print("\n[dim]🔍 Đang phân tích...[/dim]")
            result = analyze(text=text)
            print_result(result)

        except KeyboardInterrupt:
            console.print("\n[dim]Tạm biệt![/dim]")
            sys.exit(0)
        except Exception as e:
            console.print(f"[red]Lỗi: {e}[/red]")


if __name__ == "__main__":
    main()
