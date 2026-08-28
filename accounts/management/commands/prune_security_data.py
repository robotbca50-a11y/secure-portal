from django.core.management.base import BaseCommand
from django.utils import timezone

from accounts.models import OTPCode, SecurityEvent


class Command(BaseCommand):
    help = (
        "Hapus data keamanan lama (SecurityEvent & OTPCode) agar ukuran "
        "database tetap terkendali pada beban 100-1000 pengguna."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--events-days",
            type=int,
            default=90,
            help="Maksimal umur SecurityEvent dalam hari (default 90).",
        )
        parser.add_argument(
            "--otp-days",
            type=int,
            default=30,
            help="Maksimal umur OTPCode dalam hari (default 30).",
        )

    def handle(self, *args, **options):
        now = timezone.now()
        cutoff_events = now - timezone.timedelta(days=options["events_days"])
        cutoff_otp = now - timezone.timedelta(days=options["otp_days"])

        events_deleted, _ = SecurityEvent.objects.filter(created_at__lt=cutoff_events).delete()
        otp_deleted, _ = OTPCode.objects.filter(created_at__lt=cutoff_otp).delete()

        self.stdout.write(
            self.style.SUCCESS(
                f"Retensi: hapus {events_deleted} SecurityEvent "
                f"(> {options['events_days']} hari) dan {otp_deleted} OTPCode "
                f"(> {options['otp_days']} hari)."
            )
        )