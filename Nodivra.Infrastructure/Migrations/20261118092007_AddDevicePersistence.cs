using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Nodivra.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddDevicePersistence : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "DeviceRecordId",
                table: "Devices",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Devices_DeviceRecordId",
                table: "Devices",
                column: "DeviceRecordId");

            migrationBuilder.AddForeignKey(
                name: "FK_Devices_Devices_DeviceRecordId",
                table: "Devices",
                column: "DeviceRecordId",
                principalTable: "Devices",
                principalColumn: "Id");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_Devices_Devices_DeviceRecordId",
                table: "Devices");

            migrationBuilder.DropIndex(
                name: "IX_Devices_DeviceRecordId",
                table: "Devices");

            migrationBuilder.DropColumn(
                name: "DeviceRecordId",
                table: "Devices");
        }
    }
}
